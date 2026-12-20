#pragma once

#include "macosarm/darwin_syscall.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace macosarm {

enum class GuestIoKind {
    pipe_read,
    pipe_write,
    named_fifo,
    unix_socket,
    inet_socket,
    kqueue,
    pty_master,
    pty_slave,
    char_device,
    necp,
};

enum class CharDeviceKind {
    dev_null,
    dev_zero,
    dev_random,
};

struct GuestIoObject {
    virtual ~GuestIoObject() = default;
    [[nodiscard]] virtual GuestIoKind kind() const noexcept = 0;
    [[nodiscard]] virtual bool nonblocking() const noexcept = 0;
    virtual void set_nonblocking(bool value) noexcept = 0;
    [[nodiscard]] virtual bool no_sigpipe() const noexcept = 0;
    virtual void set_no_sigpipe(bool value) noexcept = 0;
    [[nodiscard]] virtual std::uint32_t status_flags() const noexcept = 0;
    [[nodiscard]] virtual std::uint16_t darwin_mode() const noexcept = 0;
    [[nodiscard]] virtual std::int32_t darwin_rdev() const noexcept { return 0; }
    [[nodiscard]] virtual std::uint64_t rcv_timeout_ns() const noexcept { return 0ULL; }
    [[nodiscard]] virtual std::uint64_t snd_timeout_ns() const noexcept { return 0ULL; }
};

struct GuestIoDescriptorBridge {
    std::function<std::shared_ptr<void>(std::int32_t)> export_fd{};
    std::function<std::int32_t(std::shared_ptr<void>)> import_fd{};
    std::function<std::uint32_t(std::span<DarwinHostServices::HostPollQuery>)> query_readiness{};
    std::function<std::shared_ptr<GuestIoObject>(std::int32_t)> lookup_io{};
    std::function<DarwinHostServices::HostVnodeEventResult(std::int32_t, std::uint64_t)> query_vnode_events{};
    std::function<DarwinHostServices::HostChildWaitResult(std::uint32_t)> peek_child_exit{};
};

class GuestIoEngine;

struct VirtualUnixConnection {
    virtual ~VirtualUnixConnection() = default;
    virtual void on_client_data(
        std::span<const std::byte> data,
        std::span<const std::shared_ptr<GuestIoObject>> passed_io,
        GuestIoEngine& engine,
        const std::function<void(std::span<const std::byte>)>& write_reply) = 0;
};

using VirtualUnixServiceFactory = std::function<std::shared_ptr<VirtualUnixConnection>()>;

class GuestIoEngine {
public:
    static constexpr std::size_t kPipeCapacity = 65536;
    static constexpr std::size_t kSocketBufferCapacity = 65536;
    static constexpr std::size_t kMaxDgramQueue = 64;
    static constexpr std::size_t kMaxKqueueFilters = 1024;
    static constexpr std::size_t kMaxPassedFds = 32;

    explicit GuestIoEngine(bool allow_external_network = false) noexcept;
    ~GuestIoEngine();

    GuestIoEngine(const GuestIoEngine&) = delete;
    GuestIoEngine& operator=(const GuestIoEngine&) = delete;

    void set_allow_external_network(bool allow) noexcept { allow_external_network_ = allow; }
    [[nodiscard]] bool allow_external_network() const noexcept { return allow_external_network_; }

    struct PipePair {
        std::shared_ptr<GuestIoObject> read_end;
        std::shared_ptr<GuestIoObject> write_end;
        std::uint32_t error{};
    };
    [[nodiscard]] PipePair create_pipe();

    struct SocketObjectResult {
        std::shared_ptr<GuestIoObject> object;
        std::uint32_t error{};
    };
    struct SocketPairObjectsResult {
        std::shared_ptr<GuestIoObject> first;
        std::shared_ptr<GuestIoObject> second;
        std::uint32_t error{};
    };

    [[nodiscard]] std::uint32_t create_named_fifo(std::string_view canonical_path, std::uint32_t perm_mode);
    [[nodiscard]] bool has_named_fifo(std::string_view canonical_path) const;
    [[nodiscard]] std::optional<std::uint16_t> named_fifo_mode(std::string_view canonical_path) const;
    bool set_named_fifo_mode(std::string_view canonical_path, std::uint32_t perm_mode);
    bool remove_named_fifo(std::string_view canonical_path);
    bool rename_named_fifo(std::string_view from_path, std::string_view to_path);
    [[nodiscard]] std::vector<std::string> list_named_fifos_in_dir(std::string_view dir_path) const;
    [[nodiscard]] SocketObjectResult open_named_fifo(std::string_view canonical_path, std::uint32_t open_flags);

    [[nodiscard]] SocketObjectResult create_socket(std::int32_t domain, std::int32_t type, std::int32_t protocol,
                                                   std::uint32_t caller_pid = 1U);
    [[nodiscard]] SocketPairObjectsResult create_socketpair(std::int32_t domain, std::int32_t type, std::int32_t protocol,
                                                            std::uint32_t caller_pid = 1U);
    [[nodiscard]] SocketObjectResult create_kqueue(bool guarded, std::uint64_t guard, std::uint32_t guard_flags);
    [[nodiscard]] SocketObjectResult open_pty_master(bool nonblocking);
    [[nodiscard]] SocketObjectResult open_pty_slave(std::string_view slave_path, bool nonblocking);
    [[nodiscard]] SocketObjectResult open_char_device(CharDeviceKind device, bool nonblocking);
    [[nodiscard]] SocketObjectResult open_necp(std::uint32_t flags);
    [[nodiscard]] DarwinHostServices::HostNecpActionResult necp_client_action(
        GuestIoObject& object,
        std::uint32_t action,
        std::span<const std::byte> client_id,
        std::span<const std::byte> in_buffer,
        std::size_t out_buffer_cap);
    [[nodiscard]] bool has_pty_slave(std::string_view slave_path) const;
    [[nodiscard]] std::string pty_slave_path(const GuestIoObject& object) const;
    [[nodiscard]] std::string virtual_device_path(const GuestIoObject& object) const;
    [[nodiscard]] std::int32_t virtual_device_rdev(std::string_view path) const;
    [[nodiscard]] std::vector<std::string> list_pty_slave_names() const;
    [[nodiscard]] std::uint32_t pty_ioctl(
        GuestIoObject& object,
        std::uint32_t command,
        std::span<std::byte> arg_bytes,
        std::uint32_t caller_pid);

    [[nodiscard]] HostReadResult read(GuestIoObject& object, std::span<std::byte> out);
    [[nodiscard]] HostWriteResult write(GuestIoObject& object, std::span<const std::byte> data);
    [[nodiscard]] std::uint32_t bytes_available(GuestIoObject& object, std::uint32_t& bytes);
    void query_object_readiness(GuestIoObject& object, DarwinHostServices::HostPollQuery& query);

    [[nodiscard]] std::uint32_t bind(GuestIoObject& object, std::span<const std::byte> darwin_addr);
    [[nodiscard]] std::uint32_t listen(GuestIoObject& object, std::int32_t backlog);
    struct AcceptObjectResult {
        std::shared_ptr<GuestIoObject> client;
        std::vector<std::byte> peer_address;
        std::uint32_t error{};
    };
    [[nodiscard]] AcceptObjectResult accept(GuestIoObject& object, bool nonblocking);
    [[nodiscard]] std::uint32_t connect(GuestIoObject& object, std::span<const std::byte> darwin_addr, bool nonblocking,
                                        std::uint32_t caller_pid = 1U);
    [[nodiscard]] DarwinHostServices::HostSocketTransferResult send(
        GuestIoObject& object,
        std::span<const std::byte> data,
        std::uint32_t flags,
        std::span<const std::byte> dest_addr,
        std::span<const std::int32_t> pass_fds,
        const GuestIoDescriptorBridge& bridge);
    [[nodiscard]] DarwinHostServices::HostSocketTransferResult recv(
        GuestIoObject& object,
        std::span<std::byte> buffer,
        std::uint32_t flags,
        bool want_addr,
        bool want_fds,
        const GuestIoDescriptorBridge& bridge);
    [[nodiscard]] std::uint32_t shutdown(GuestIoObject& object, std::int32_t how);
    [[nodiscard]] DarwinHostServices::HostSocketTransferResult address(GuestIoObject& object, bool peer);
    [[nodiscard]] std::uint32_t set_option(GuestIoObject& object, std::int32_t level, std::int32_t option,
                                           std::span<const std::byte> value);
    [[nodiscard]] DarwinHostServices::HostSocketTransferResult get_option(
        GuestIoObject& object, std::int32_t level, std::int32_t option, std::size_t max_len);

    [[nodiscard]] DarwinHostServices::HostKeventResult poll_kqueue(
        GuestIoObject& kq_object,
        std::span<const DarwinHostServices::DarwinKevent> changes,
        std::span<DarwinHostServices::DarwinKevent> events,
        std::uint64_t now_nanoseconds,
        std::uint32_t pending_signals,
        const GuestIoDescriptorBridge& bridge);

    void register_virtual_unix_service(std::string path, VirtualUnixServiceFactory factory);
    void unregister_unix_path(const std::string& path, const GuestIoObject* owner) noexcept;
    void unregister_pty(const std::string& slave_path) noexcept;

private:
    bool allow_external_network_{};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
    std::unordered_map<std::string, std::weak_ptr<GuestIoObject>> unix_bound_;
    std::unordered_map<std::string, VirtualUnixServiceFactory> virtual_unix_services_;
    std::unordered_map<std::string, std::weak_ptr<void>> ptys_;
    std::unordered_map<std::string, std::shared_ptr<void>> named_fifos_;
    std::uint32_t next_pty_unit_{0U};
};

} // namespace macosarm
