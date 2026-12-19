#pragma once

#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

inline constexpr std::string_view kHostLogdServiceName = "com.apple.logd";
inline constexpr std::string_view kHostLogdEventsServiceName = "com.apple.logd.events";

// Callback used by HostLogd to read live bytes from the guest's registered
// 256 KB firehose buffer (guest VA + byte span).
using HostLogdGuestMemoryReader = std::function<bool(std::uint64_t, std::span<std::byte>)>;

struct HostLogTracepoint {
    std::uint8_t stream{};
    std::uint8_t ft_namespace{};
    std::uint8_t ft_type{};
    std::uint16_t ft_flags{};
    std::uint32_t ft_code{};
    std::uint64_t thread_id{};
    std::uint64_t timestamp{};
    std::vector<std::byte> payload;
};

struct HostOversizeLogRecord {
    std::uint64_t stream_id{};
    std::uint64_t message_id{};
    std::uint64_t timestamp{};
    std::vector<std::byte> commands;
    std::vector<std::byte> pubdata;
    std::vector<std::byte> privdata;
};

struct HostLogImageSections {
    std::array<std::byte, 16> uuid{};
    std::string path;
    std::size_t section_count{};
};

struct HostLogdStats {
    std::uint64_t register_count{};
    std::uint64_t push_sync_count{};
    std::uint64_t push_async_count{};
    std::uint64_t drained_chunk_count{};
    std::uint64_t tracepoint_count{};
    std::uint64_t oversize_count{};
    std::uint64_t image_sections_count{};
};

class HostLogdSession {
public:
    using TracepointCallback = std::function<void(const HostLogTracepoint&)>;
    using OversizeCallback = std::function<void(const HostOversizeLogRecord&)>;

    void set_callbacks(TracepointCallback on_tp, OversizeCallback on_oversize);

    void record_register();
    void record_push(bool is_sync);
    void record_drained_chunk();
    void record_tracepoint(HostLogTracepoint tp);
    void record_oversize(HostOversizeLogRecord rec);
    void record_image_sections(HostLogImageSections sec);

    [[nodiscard]] HostLogdStats stats() const;
    [[nodiscard]] std::vector<HostLogTracepoint> tracepoints() const;
    [[nodiscard]] std::vector<HostOversizeLogRecord> oversize_records() const;
    [[nodiscard]] std::vector<HostLogImageSections> image_sections() const;

private:
    mutable std::mutex mutex_;
    HostLogdStats stats_{};
    std::vector<HostLogTracepoint> tracepoints_;
    std::vector<HostOversizeLogRecord> oversize_;
    std::vector<HostLogImageSections> sections_;
    TracepointCallback on_tracepoint_;
    OversizeCallback on_oversize_;
};

// Install clean-room Apple Unified Logging daemons:
//   - "com.apple.logd": Firehose Mach MIG subsystem (11600..11604: register,
//     push_and_wait, push_async, get_logging_prefs, should_send_strings) with
//     live 256 KB shared firehose ring draining and push_notify_async replies.
//   - "com.apple.logd.events": XPC pipe service receiving oversize log records
//     (operation=3) and Mach-O __os_trace section tables (operation=4).
[[nodiscard]] std::shared_ptr<HostLogdSession> install_host_logd(
    MachContext& context,
    HostLogdGuestMemoryReader guest_reader = {},
    std::shared_ptr<HostLogdSession> existing_session = {});

} // namespace macosarm
