#include "macosarm/address_space.hpp"
#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

int fail(const char* message) {
    std::cerr << "test_fifo_sendfile_itimer failed: " << message << '\n';
    return 1;
}

void write_u32_le(std::span<std::byte> out, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) {
        out[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_u64_le(std::span<std::byte> out, std::size_t off, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) {
        out[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

std::uint32_t read_u32_le(std::span<const std::byte> in, std::size_t off) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(in[off + i])) << (i * 8U);
    }
    return v;
}

std::uint64_t read_u64_le(std::span<const std::byte> in, std::size_t off) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(in[off + i])) << (i * 8U);
    }
    return v;
}

class MockFifoSendfileHost final : public macosarm::DarwinHostServices {
public:
    macosarm::GuestIoEngine io{false};
    std::uint64_t now_ns{1000000000ULL};
    std::unordered_map<std::int32_t, std::shared_ptr<macosarm::GuestIoObject>> io_fds;
    std::unordered_map<std::int32_t, std::vector<std::byte>> reg_files;
    std::int32_t next_fd{10};

    std::int32_t add_regular_file(std::string_view content) {
        const std::int32_t fd = next_fd++;
        std::vector<std::byte> bytes(content.size());
        std::memcpy(bytes.data(), content.data(), content.size());
        reg_files.emplace(fd, std::move(bytes));
        return fd;
    }

    std::int32_t add_io(std::shared_ptr<macosarm::GuestIoObject> obj) {
        const std::int32_t fd = next_fd++;
        io_fds.emplace(fd, std::move(obj));
        return fd;
    }

    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override {
        return {0U, macosarm::kDarwinErrnoEbadf};
    }

    macosarm::HostMonotonicTimeResult monotonic_time() override { return {now_ns, 0U}; }

    macosarm::HostPathOperationResult make_fifo(std::string_view path, std::uint32_t mode) override {
        return {io.create_named_fifo(path, mode)};
    }

    macosarm::HostStatResult file_status(std::int32_t fd) override {
        if (const auto it = reg_files.find(fd); it != reg_files.end()) {
            macosarm::HostStatResult res{};
            res.status.mode = static_cast<std::uint16_t>(macosarm::kDarwinModeRegular | 0644U);
            res.status.size = static_cast<std::int64_t>(it->second.size());
            return res;
        }
        if (const auto it = io_fds.find(fd); it != io_fds.end()) {
            macosarm::HostStatResult res{};
            res.status.mode = it->second->darwin_mode();
            return res;
        }
        return {{}, macosarm::kDarwinErrnoEbadf};
    }

    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (reg_files.find(fd) != reg_files.end()) {
            return {0U, macosarm::kDarwinOpenReadOnly, 0U};
        }
        if (const auto it = io_fds.find(fd); it != io_fds.end()) {
            return {0U, it->second->status_flags(), 0U};
        }
        return {0U, 0U, macosarm::kDarwinErrnoEbadf};
    }

    macosarm::HostReadResult read_at(std::int32_t fd, std::span<std::byte> bytes, std::int64_t offset) override {
        const auto it = reg_files.find(fd);
        if (it == reg_files.end()) return {0U, macosarm::kDarwinErrnoEbadf};
        if (offset < 0) return {0U, macosarm::kDarwinErrnoEinval};
        const auto off = static_cast<std::size_t>(offset);
        if (off >= it->second.size()) return {0U, 0U};
        const std::size_t count = std::min(bytes.size(), it->second.size() - off);
        std::memcpy(bytes.data(), it->second.data() + off, count);
        return {count, 0U};
    }

    HostSocketTransferResult send_socket(
        std::int32_t fd,
        std::span<const std::byte> data,
        std::uint32_t flags,
        std::span<const std::byte> dest_addr,
        std::span<const std::int32_t> pass_fds) override {
        const auto it = io_fds.find(fd);
        if (it == io_fds.end()) {
            HostSocketTransferResult err{};
            err.error = macosarm::kDarwinErrnoEnotsock;
            return err;
        }
        macosarm::GuestIoDescriptorBridge bridge{};
        return io.send(*it->second, data, flags, dest_addr, pass_fds, bridge);
    }

    HostSocketTransferResult recv_socket(
        std::int32_t fd,
        std::span<std::byte> buffer,
        std::uint32_t flags,
        bool want_addr,
        bool want_fds) override {
        const auto it = io_fds.find(fd);
        if (it == io_fds.end()) {
            HostSocketTransferResult err{};
            err.error = macosarm::kDarwinErrnoEnotsock;
            return err;
        }
        macosarm::GuestIoDescriptorBridge bridge{};
        return io.recv(*it->second, buffer, flags, want_addr, want_fds, bridge);
    }
};

bool run_syscall(
    macosarm::CpuState& state,
    macosarm::GuestAddressSpace& mem,
    macosarm::DarwinHostServices& host,
    macosarm::MachContext& mach,
    std::uint64_t num,
    bool cooperative = true) {
    state.x[16] = num;
    state.pstate = 0U;
    const macosarm::ExecutionResult exec{macosarm::StopReason::supervisor_call, 1U, macosarm::kDarwinSvcImmediate, macosarm::VmError::none};
    const auto main_id = mach.main_thread_identity();
    const auto res = macosarm::dispatch_darwin_syscall(state, mem, exec, host, mach, &main_id, cooperative);
    return static_cast<bool>(res);
}

} // namespace

int main() {
    MockFifoSendfileHost host;
    macosarm::GuestAddressSpace mem;
    macosarm::MachContext mach;
    const std::uint64_t buf_base = 0x100000ULL;
    if (!mem.map(buf_base, 0x4000U, macosarm::Protection::read | macosarm::Protection::write)) {
        return fail("map scratch");
    }

    // 1. Named FIFO unit tests (mkfifo, mkfifo_extended, ENXIO, read/write/poll/EOF, rename/remove/list)
    {
        const std::string p1 = "/tmp/unit_a.fifo";
        if (!mem.write(buf_base, std::as_bytes(std::span{p1.c_str(), p1.size() + 1U}))) return fail("write p1");
        macosarm::CpuState st{};
        st.x[0] = buf_base;
        st.x[1] = 0640U;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysMkfifo)) return fail("mkfifo dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("mkfifo failed");
        if (!host.io.has_named_fifo(p1)) return fail("has_named_fifo false");
        const auto mode1 = host.io.named_fifo_mode(p1);
        if (!mode1 || *mode1 != static_cast<std::uint16_t>(macosarm::kDarwinModeFifo | 0640U)) return fail("fifo mode");

        // Duplicate mkfifo -> EEXIST
        st = {};
        st.x[0] = buf_base;
        st.x[1] = 0640U;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysMkfifo)) return fail("mkfifo dup dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) == 0U || st.x[0] != macosarm::kDarwinErrnoEexist) {
            return fail("mkfifo duplicate did not return EEXIST");
        }

        // mkfifo_extended (#291): mode is in x3
        const std::string p2 = "/tmp/unit_b.fifo";
        if (!mem.write(buf_base + 0x100U, std::as_bytes(std::span{p2.c_str(), p2.size() + 1U}))) return fail("write p2");
        st = {};
        st.x[0] = buf_base + 0x100U;
        st.x[1] = 501U;
        st.x[2] = 20U;
        st.x[3] = 0600U;
        st.x[4] = 0U;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysMkfifoExtended)) return fail("mkfifo_ext dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("mkfifo_ext failed");
        const auto mode2 = host.io.named_fifo_mode(p2);
        if (!mode2 || *mode2 != static_cast<std::uint16_t>(macosarm::kDarwinModeFifo | 0600U)) return fail("fifo2 mode");

        // O_WRONLY | O_NONBLOCK with no readers -> ENXIO (6)
        const auto nx = host.io.open_named_fifo(p1, macosarm::kDarwinOpenWriteOnly | macosarm::kDarwinOpenNonblock);
        if (nx.error != 6U || nx.object != nullptr) return fail("expected ENXIO on writer without reader");

        // Open reader, then writer, write data, poll, read, close writer -> POLLHUP + EOF
        auto rd = host.io.open_named_fifo(p1, macosarm::kDarwinOpenReadOnly | macosarm::kDarwinOpenNonblock);
        if (rd.error != 0U || !rd.object) return fail("open reader failed");
        auto wr = host.io.open_named_fifo(p1, macosarm::kDarwinOpenWriteOnly | macosarm::kDarwinOpenNonblock);
        if (wr.error != 0U || !wr.object) return fail("open writer failed");

        const char payload[] = "hello-fifo";
        const auto wres = host.io.write(*wr.object, std::as_bytes(std::span{payload, 10U}));
        if (!wres || wres.bytes_written != 10U) return fail("fifo write failed");

        std::uint32_t avail = 0U;
        if (host.io.bytes_available(*rd.object, avail) != 0U || avail != 10U) return fail("fifo FIONREAD");

        macosarm::DarwinHostServices::HostPollQuery q{};
        q.events = macosarm::kDarwinPollIn;
        host.io.query_object_readiness(*rd.object, q);
        if ((q.revents & macosarm::kDarwinPollIn) == 0 || (q.revents & macosarm::kDarwinPollHup) != 0) {
            return fail("fifo poll before writer close");
        }

        std::array<std::byte, 16> rbuf{};
        const auto rres = host.io.read(*rd.object, rbuf);
        if (!rres || rres.bytes_read != 10U || std::memcmp(rbuf.data(), payload, 10U) != 0) {
            return fail("fifo read mismatch");
        }
        // Writer still open, buffer empty -> EAGAIN
        const auto again = host.io.read(*rd.object, rbuf);
        if (again.error != macosarm::kDarwinErrnoEagain) return fail("expected EAGAIN while writer open");

        // Close writer -> POLLHUP + EOF (0 bytes)
        wr.object.reset();
        q = {};
        q.events = macosarm::kDarwinPollIn;
        host.io.query_object_readiness(*rd.object, q);
        if ((q.revents & macosarm::kDarwinPollHup) == 0) return fail("expected POLLHUP after writer close");
        const auto eof = host.io.read(*rd.object, rbuf);
        if (!eof || eof.bytes_read != 0U) return fail("expected EOF after writer close");

        // Directory listing, rename, chmod, remove
        const auto listed = host.io.list_named_fifos_in_dir("/tmp");
        if (listed.size() != 2U) return fail("list_named_fifos_in_dir count");
        if (!host.io.set_named_fifo_mode(p1, 0666U)) return fail("set_named_fifo_mode");
        if (!host.io.rename_named_fifo(p1, "/tmp/unit_a_moved.fifo")) return fail("rename_named_fifo");
        if (host.io.has_named_fifo(p1) || !host.io.has_named_fifo("/tmp/unit_a_moved.fifo")) return fail("rename verify");
        if (!host.io.remove_named_fifo("/tmp/unit_a_moved.fifo")) return fail("remove_named_fifo");
        if (!host.io.remove_named_fifo(p2)) return fail("remove_named_fifo p2");
    }

    // 2. Darwin sendfile(2) (#337) unit tests: headers + file slice + trailers + bounded len + errors
    {
        const std::int32_t ffd = host.add_regular_file("abcdefghij0123456789");
        auto pair = host.io.create_socketpair(macosarm::kDarwinAfUnix, macosarm::kDarwinSockStream, 0);
        if (pair.error != 0U || !pair.first || !pair.second) return fail("socketpair failed");
        const std::int32_t s0 = host.add_io(std::move(pair.first));
        const std::int32_t s1 = host.add_io(std::move(pair.second));

        const std::uint64_t len_addr = buf_base + 0x200U;
        const std::uint64_t hdtr_addr = buf_base + 0x240U;
        const std::uint64_t hiov_addr = buf_base + 0x280U;
        const std::uint64_t tiov_addr = buf_base + 0x2a0U;
        const std::uint64_t hstr_addr = buf_base + 0x300U;
        const std::uint64_t tstr_addr = buf_base + 0x340U;

        const char hstr[] = "HDR:";
        const char tstr[] = ":TRL";
        if (!mem.write(hstr_addr, std::as_bytes(std::span{hstr, 4U}))) return fail("write hstr");
        if (!mem.write(tstr_addr, std::as_bytes(std::span{tstr, 4U}))) return fail("write tstr");

        std::array<std::byte, 16> iov{};
        write_u64_le(iov, 0U, hstr_addr);
        write_u64_le(iov, 8U, 4U);
        if (!mem.write(hiov_addr, iov)) return fail("write hiov");
        write_u64_le(iov, 0U, tstr_addr);
        write_u64_le(iov, 8U, 4U);
        if (!mem.write(tiov_addr, iov)) return fail("write tiov");

        std::array<std::byte, 32> hdtr{};
        write_u64_le(hdtr, 0U, hiov_addr);
        write_u32_le(hdtr, 8U, 1U);
        write_u64_le(hdtr, 16U, tiov_addr);
        write_u32_le(hdtr, 24U, 1U);
        if (!mem.write(hdtr_addr, hdtr)) return fail("write hdtr");

        std::array<std::byte, 8> len_buf{};
        write_u64_le(len_buf, 0U, 0ULL); // 0 -> send until EOF
        if (!mem.write(len_addr, len_buf)) return fail("write len=0");

        macosarm::CpuState st{};
        st.x[0] = static_cast<std::uint64_t>(ffd);
        st.x[1] = static_cast<std::uint64_t>(s0);
        st.x[2] = 10ULL; // offset 10 -> "0123456789"
        st.x[3] = len_addr;
        st.x[4] = hdtr_addr;
        st.x[5] = 0ULL;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSendfile)) return fail("sendfile dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("sendfile failed");
        if (!mem.read(len_addr, len_buf) || read_u64_le(len_buf, 0U) != 18ULL) return fail("sendfile len mismatch");

        std::array<std::byte, 64> rx{};
        const auto rr = host.recv_socket(s1, rx, 0U, false, false);
        if (!rr || rr.bytes != 18U || std::memcmp(rx.data(), "HDR:0123456789:TRL", 18U) != 0) {
            return fail("sendfile payload mismatch");
        }

        // Bounded sendfile with trailers (XNU: *len = 7 caps hdr+file to 4+3, then appends 4-byte trailer -> 11 bytes)
        write_u64_le(len_buf, 0U, 7ULL);
        if (!mem.write(len_addr, len_buf)) return fail("write len=7");
        st = {};
        st.x[0] = static_cast<std::uint64_t>(ffd);
        st.x[1] = static_cast<std::uint64_t>(s0);
        st.x[2] = 0ULL;
        st.x[3] = len_addr;
        st.x[4] = hdtr_addr;
        st.x[5] = 0ULL;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSendfile)) return fail("bounded sendfile dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("bounded sendfile failed");
        if (!mem.read(len_addr, len_buf) || read_u64_le(len_buf, 0U) != 11ULL) return fail("bounded sendfile len");
        const auto rr2 = host.recv_socket(s1, rx, 0U, false, false);
        if (!rr2 || rr2.bytes != 11U || std::memcmp(rx.data(), "HDR:abc:TRL", 11U) != 0) {
            return fail("bounded sendfile payload mismatch");
        }

        // Bounded sendfile without trailers: *len = 7 with 4-byte header -> 4 hdr + 3 file ("abc")
        write_u64_le(hdtr, 16U, 0ULL);
        write_u32_le(hdtr, 24U, 0U);
        if (!mem.write(hdtr_addr, hdtr)) return fail("write hdtr no-trailer");
        write_u64_le(len_buf, 0U, 7ULL);
        if (!mem.write(len_addr, len_buf)) return fail("write len=7 no-trailer");
        st = {};
        st.x[0] = static_cast<std::uint64_t>(ffd);
        st.x[1] = static_cast<std::uint64_t>(s0);
        st.x[2] = 0ULL;
        st.x[3] = len_addr;
        st.x[4] = hdtr_addr;
        st.x[5] = 0ULL;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSendfile)) return fail("bounded no-trl dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("bounded no-trl failed");
        if (!mem.read(len_addr, len_buf) || read_u64_le(len_buf, 0U) != 7ULL) return fail("bounded no-trl len");
        const auto rr3 = host.recv_socket(s1, rx, 0U, false, false);
        if (!rr3 || rr3.bytes != 7U || std::memcmp(rx.data(), "HDR:abc", 7U) != 0) {
            return fail("bounded no-trl payload mismatch");
        }

        // Passing a socket as file fd -> EINVAL
        st = {};
        st.x[0] = static_cast<std::uint64_t>(s1);
        st.x[1] = static_cast<std::uint64_t>(s0);
        st.x[2] = 0ULL;
        st.x[3] = len_addr;
        st.x[4] = 0ULL;
        st.x[5] = 0ULL;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSendfile)) return fail("invalid fd dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) == 0U || st.x[0] != macosarm::kDarwinErrnoEinval) {
            return fail("sendfile non-regular fd did not return EINVAL");
        }
    }

    // 3. setitimer (#83) / getitimer (#86): arm, query, fire repeating SIGALRM, wake sigsuspend, disarm
    {
        const std::uint64_t itv_addr = buf_base + 0x400U;
        const std::uint64_t oitv_addr = buf_base + 0x440U;
        std::array<std::byte, 32> itv{};
        // interval = 50ms, value = 20ms
        write_u64_le(itv, 0U, 0ULL);
        write_u32_le(itv, 8U, 50000U);
        write_u64_le(itv, 16U, 0ULL);
        write_u32_le(itv, 24U, 20000U);
        if (!mem.write(itv_addr, itv)) return fail("write itv");

        macosarm::CpuState st{};
        st.x[0] = 0U; // ITIMER_REAL
        st.x[1] = itv_addr;
        st.x[2] = oitv_addr;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSetitimer)) return fail("setitimer dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("setitimer failed");
        if (!mach.has_armed_interval_timer()) return fail("interval timer not armed");
        const auto next_dl = mach.next_wait_deadline();
        if (!next_dl || *next_dl != host.now_ns + 20000000ULL) return fail("next_wait_deadline mismatch");

        // Advance 5ms and query getitimer -> ~15ms remaining, 50ms interval
        host.now_ns += 5000000ULL;
        st = {};
        st.x[0] = 0U;
        st.x[1] = oitv_addr;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysGetitimer)) return fail("getitimer dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U || st.x[0] != 0U) return fail("getitimer failed");
        std::array<std::byte, 32> out{};
        if (!mem.read(oitv_addr, out)) return fail("read getitimer");
        if (read_u32_le(out, 8U) != 50000U || read_u32_le(out, 24U) != 15000U) return fail("getitimer values");

        // Park main thread in sigsuspend, advance past deadline -> expires, sets SIGALRM pending, wakes with EINTR
        st = {};
        st.x[0] = 0U; // empty mask
        st.pc = 0x400004ULL;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSigsuspend, true)) return fail("sigsuspend dispatch");
        if (!mach.wait_continuation(mach.main_thread_identity())) return fail("sigsuspend did not park");

        host.now_ns += 15000000ULL; // reaches initial 20ms deadline
        mach.expire_waits(host.now_ns);
        const std::uint32_t sigalrm_bit = 1U << (14U - 1U);
        if ((mach.signals().pending_process & sigalrm_bit) == 0U) return fail("SIGALRM not pending on expire");
        const auto done = mach.take_wait_completion(mach.main_thread_identity(), &mem);
        if (!done || !done->result || *done->result != macosarm::kDarwinErrnoEintr) {
            return fail("sigsuspend not woken with EINTR by SIGALRM");
        }
        // Repeating timer must reschedule +50ms from previous deadline
        const auto next_dl2 = mach.next_wait_deadline();
        if (!next_dl2 || *next_dl2 != host.now_ns + 50000000ULL) return fail("repeating interval deadline mismatch");

        // Disarm and verify previous remaining & interval returned in ovalue
        std::array<std::byte, 32> zero{};
        if (!mem.write(itv_addr, zero)) return fail("write zero itv");
        st = {};
        st.x[0] = 0U;
        st.x[1] = itv_addr;
        st.x[2] = oitv_addr;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSetitimer)) return fail("disarm setitimer");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U) return fail("disarm failed");
        if (mach.has_armed_interval_timer()) return fail("timer still armed after disarm");
        if (!mem.read(oitv_addr, out) || read_u32_le(out, 8U) != 50000U || read_u32_le(out, 24U) != 50000U) {
            return fail("disarm ovalue mismatch");
        }

        // ITIMER_VIRTUAL (1) -> SIGVTALRM (26)
        write_u64_le(itv, 0U, 0ULL);
        write_u32_le(itv, 8U, 0U);
        write_u64_le(itv, 16U, 0ULL);
        write_u32_le(itv, 24U, 10000U); // 10ms one-shot
        if (!mem.write(itv_addr, itv)) return fail("write vtalrm itv");
        st = {};
        st.x[0] = 1U; // ITIMER_VIRTUAL
        st.x[1] = itv_addr;
        st.x[2] = 0U;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSetitimer)) return fail("setitimer virtual");
        if ((st.pstate & macosarm::kA64PstateCarry) != 0U) return fail("setitimer virtual failed");
        host.now_ns += 10000000ULL;
        mach.expire_waits(host.now_ns);
        if ((mach.signals().pending_process & (1U << (26U - 1U))) == 0U) return fail("SIGVTALRM not pending");
        if (mach.has_armed_interval_timer()) return fail("one-shot virtual timer still armed");

        // Invalid which (3) -> EINVAL
        st = {};
        st.x[0] = 3U;
        st.x[1] = itv_addr;
        st.x[2] = 0U;
        if (!run_syscall(st, mem, host, mach, macosarm::kDarwinSysSetitimer)) return fail("bad which dispatch");
        if ((st.pstate & macosarm::kA64PstateCarry) == 0U || st.x[0] != macosarm::kDarwinErrnoEinval) {
            return fail("invalid which did not return EINVAL");
        }
    }

    return 0;
}
