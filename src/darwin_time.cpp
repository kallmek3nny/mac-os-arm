#include "macosarm/darwin_syscall.hpp"

#include <algorithm>

namespace macosarm {

HostMonotonicTimeResult DarwinHostServices::continuous_time_base() {
    const auto before = monotonic_time();
    if (!before) return before;
    const auto continuous = continuous_time();
    if (!continuous) return continuous;
    const auto after = monotonic_time();
    if (!after) return after;
    if (after.nanoseconds < before.nanoseconds || continuous.nanoseconds < before.nanoseconds) {
        return {0, kDarwinErrnoEio};
    }
    const auto lower = continuous.nanoseconds > after.nanoseconds ? continuous.nanoseconds - after.nanoseconds : 0;
    const auto upper = continuous.nanoseconds - before.nanoseconds;
    if (continuous_offset_floor_ && *continuous_offset_floor_ > upper) return {0, kDarwinErrnoEio};
    // Keeping the strongest lower bound avoids converting ordinary sampling
    // jitter into a backwards timebase change or a repeated userspace retry.
    continuous_offset_floor_ = std::max(continuous_offset_floor_.value_or(0), lower);
    return {*continuous_offset_floor_, 0};
}

} // namespace macosarm
