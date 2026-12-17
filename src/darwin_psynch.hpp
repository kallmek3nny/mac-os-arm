#ifndef MACOSARM_DARWIN_PSYNCH_HPP
#define MACOSARM_DARWIN_PSYNCH_HPP

#include <cstdint>

namespace macosarm {

struct CpuState;
class DarwinHostServices;
class GuestAddressSpace;
class MachContext;
struct MachThreadIdentity;
struct SyscallDispatchResult;

[[nodiscard]] bool is_darwin_psynch_syscall(std::uint64_t syscall_number) noexcept;

[[nodiscard]] SyscallDispatchResult dispatch_darwin_psynch(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* thread,
    bool cooperative,
    std::uint64_t syscall_number);

} // namespace macosarm

#endif // MACOSARM_DARWIN_PSYNCH_HPP
