#include "macosarm/host_windowserver.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

constexpr std::uint32_t kMigBadId = 0xfffffed1U; // -303 (MIG_BAD_ID)

// Verified macOS 27 SkyLight MIG message IDs (from SkyLight.framework 26A428):
constexpr std::uint32_t kSlsGetServerVersionMsgId = 0x7148U;   // 29000
constexpr std::uint32_t kSlsGetSessionPortMsgId = 0x7152U;     // 29010
constexpr std::uint32_t kSlsNewConnectionPortMsgId = 0x7d00U;  // 32000
constexpr std::uint32_t kSlsGetDebugOptionsMsgId = 0x7d03U;    // 32003
constexpr std::uint32_t kSlsGetEventShmemMsgId = 0x7d06U;      // 32006
constexpr std::uint32_t kSlsGetDisplaySystemStateMsgId = 0x84d3U; // 34003
constexpr std::uint32_t kSlsInitDisplayStateMsgId = 0x84d6U;   // 34006

// Connection-port notification / window / event MIG IDs:
constexpr std::uint32_t kSlsSetWindowShapeMsgId = 0x7549U;             // 30025 (one-way)
constexpr std::uint32_t kSlsSetWindowPropertyMsgId = 0x7560U;          // 30048 (kCGSWindowTitle, etc.)
constexpr std::uint32_t kSlsSnarfDatagramsMsgId = 0x75a5U;             // 30117 -> reply 0x7609
constexpr std::uint32_t kSlsSetNotificationsMsgId = 0x75a7U;           // 30119
constexpr std::uint32_t kSlsGetAppearanceThemeLegacyMsgId = 0x75e0U;   // 30176
constexpr std::uint32_t kSlsCreateLayerContextMsgId = 0x7623U;         // 30243
constexpr std::uint32_t kSlsGetDockRectWithOrientationMsgId = 0x7627U; // 30247
constexpr std::uint32_t kSlsSetGestureEventSubmaskMsgId = 0x762bU;     // 30251 (one-way)
constexpr std::uint32_t kSlsNewWindowMsgId = 0x7637U;                  // 30263
constexpr std::uint32_t kSlsBindCaContextMsgId = 0x7638U;              // 30264 (wid -> CAContext ID)
constexpr std::uint32_t kSlsEnableOcclusionNotifMsgId = 0x763eU;       // 30270
constexpr std::uint32_t kSlsEnableWindowModNotifMsgId = 0x7640U;       // 30272
constexpr std::uint32_t kSlsWindowIsOrderedInMsgId = 0x7667U;          // 30311 -> reply 0x76cb
constexpr std::uint32_t kSlsSetProcessNotifyInterestsMsgId = 0x76aaU;  // 30378
constexpr std::uint32_t kSlsSetConnectionNotifyInterestsMsgId = 0x76abU; // 30379
constexpr std::uint32_t kSlsTransactionCommitSyncMsgId = 0x76deU;      // 30430
constexpr std::uint32_t kSlsGetSystemUIHasRtlMsgId = 0x76e9U;          // 30441
constexpr std::uint32_t kSlsGetUnifiedKeyMappingMsgId = 0x775aU;       // 30554
constexpr std::uint32_t kSlsGetSpaceNeedsSafeApertureMsgId = 0x7765U;  // 30565
constexpr std::uint32_t kSlsTransactionPostCommitMsgId = 0x7768U;      // 30568 (one-way + completionPort)
constexpr std::uint32_t kSlsGetSessionUidMsgId = 0x776eU;              // 30574

// Verified macOS 27 QuartzCore CARenderServer MIG message IDs:
constexpr std::uint32_t kCaCommitInlineMsgId = 0x9c42U;                // 40002
constexpr std::uint32_t kCaCommitOolMsgId = 0x9c43U;                   // 40003
constexpr std::uint32_t kCaRegisterClientMsgId = 0x9d0aU;              // 40202 -> reply 0x9d6e
constexpr std::uint32_t kCaCreateFencePortMsgId = 0x9d10U;             // 40208 -> reply 0x9d74
constexpr std::uint32_t kCaGetNeededAlignmentMsgId = 0x9d3eU;          // 40254 -> reply 0x9da2
constexpr std::uint32_t kCaGetMaxIosurfaceSizeMsgId = 0x9d51U;         // 40273 -> reply 0x9db5

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> buf, std::size_t off) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 0U])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> buf, std::size_t off) noexcept {
    return static_cast<std::uint64_t>(read_u32(buf, off)) |
        (static_cast<std::uint64_t>(read_u32(buf, off + 4U)) << 32U);
}

[[nodiscard]] std::uint16_t read_u16(std::span<const std::byte> buf, std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 0U])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 1U])) << 8U));
}

[[nodiscard]] float read_f32(std::span<const std::byte> buf, std::size_t off) noexcept {
    return std::bit_cast<float>(read_u32(buf, off));
}

[[nodiscard]] double read_f64(std::span<const std::byte> buf, std::size_t off) noexcept {
    return std::bit_cast<double>(read_u64(buf, off));
}

[[nodiscard]] float fp16_to_f32(std::uint16_t h) noexcept {
    const std::uint32_t sign = (static_cast<std::uint32_t>(h) & 0x8000U) << 16U;
    const std::uint32_t exp = (static_cast<std::uint32_t>(h) >> 10U) & 0x1fU;
    const std::uint32_t frac = static_cast<std::uint32_t>(h) & 0x03ffU;
    std::uint32_t bits = 0U;
    if (exp == 0U) {
        if (frac == 0U) {
            bits = sign;
        } else {
            // Subnormal half-float
            float v = static_cast<float>(frac) * (1.0f / 16777216.0f);
            return sign != 0U ? -v : v;
        }
    } else if (exp == 31U) {
        bits = sign | 0x7f800000U | (frac << 13U);
    } else {
        bits = sign | ((exp + 112U) << 23U) | (frac << 13U);
    }
    return std::bit_cast<float>(bits);
}

[[nodiscard]] std::uint8_t float_to_u8(float v) noexcept {
    if (!std::isfinite(v) || v <= 0.0f) return 0U;
    if (v >= 1.0f) return 255U;
    return static_cast<std::uint8_t>(std::lround(v * 255.0f));
}

void write_u32(std::span<std::byte> buf, std::size_t off, std::uint32_t v) noexcept {
    buf[off + 0U] = static_cast<std::byte>(v & 0xffU);
    buf[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    buf[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    buf[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void append_u8(std::vector<std::byte>& out, std::uint8_t v) {
    out.push_back(static_cast<std::byte>(v));
}

void append_u32(std::vector<std::byte>& out, std::uint32_t v) {
    for (unsigned shift = 0U; shift < 32U; shift += 8U) {
        out.push_back(static_cast<std::byte>((v >> shift) & 0xffU));
    }
}

void append_u32_be(std::vector<std::byte>& out, std::uint32_t v) {
    out.push_back(static_cast<std::byte>((v >> 24U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::byte>(v & 0xffU));
}

void append_u64(std::vector<std::byte>& out, std::uint64_t v) {
    for (unsigned shift = 0U; shift < 64U; shift += 8U) {
        out.push_back(static_cast<std::byte>((v >> shift) & 0xffU));
    }
}

void append_u64_be(std::vector<std::byte>& out, std::uint64_t v) {
    append_u32_be(out, static_cast<std::uint32_t>(v >> 32U));
    append_u32_be(out, static_cast<std::uint32_t>(v & 0xffffffffU));
}

void append_f32(std::vector<std::byte>& out, float v) {
    append_u32(out, std::bit_cast<std::uint32_t>(v));
}

void append_f32_be(std::vector<std::byte>& out, float v) {
    append_u32_be(out, std::bit_cast<std::uint32_t>(v));
}

void append_f64(std::vector<std::byte>& out, double v) {
    append_u64(out, std::bit_cast<std::uint64_t>(v));
}

void append_cgrect(std::vector<std::byte>& out, double x, double y, double w, double h) {
    append_f64(out, x);
    append_f64(out, y);
    append_f64(out, w);
    append_f64(out, h);
}

void append_cstr(std::vector<std::byte>& out, std::string_view s) {
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    out.push_back(std::byte{0});
}

void send_simple_reply(
    MachContext& ctx, std::uint32_t reply_port, std::uint32_t req_id, std::uint32_t ret_code) {
    if (reply_port == 0U) return;
    std::vector<std::byte> reply(36U, std::byte{0});
    const std::uint32_t bits = static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U;
    write_u32(reply, 0U, bits);
    write_u32(reply, 4U, 36U);
    write_u32(reply, 8U, 0U);
    write_u32(reply, 12U, reply_port);
    write_u32(reply, 20U, req_id + 100U);
    reply[28U] = std::byte{1}; // little-endian NDR
    write_u32(reply, 32U, ret_code);
    (void)ctx.enqueue_host_reply(reply_port, std::move(reply), 0U);
}

// Build a serialized CGSDecoder binary stream for CGSDisplaySystemState (version 0)
// matching macOS 27 SkyLight get_current_display_system_state().
[[nodiscard]] std::vector<std::byte> encode_display_system_state(
    std::uint64_t generation, std::uint32_t width, std::uint32_t height) {
    std::vector<std::byte> out;
    out.reserve(512U);

    // --- CGSDisplaySystemState header ---
    append_u32(out, 0U);         // version = 0
    append_u64(out, generation); // generation (x20+0x08)
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u8(out, 0U);          // has_uuid = 0
    append_u32(out, 1U);         // display_count = 1

    // --- CGSDisplayState[0] (version = 0) ---
    append_u32(out, 0U);         // version = 0
    append_u32(out, 1U);         // display_id = 1
    append_u32(out, 0U);         // mirror_primary
    append_u32(out, 0U);
    append_u32(out, 0U);         // matches +0x20 => unobfuscated display_id
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 0x0610U);    // vendor_id (Apple)
    append_u32(out, 0x0001U);    // model_id
    append_u32(out, 0x0001U);    // serial_number
    append_u32(out, 0U);         // unit_number
    append_u32(out, 1U);         // opengl_display_mask
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 0U);

    constexpr std::array<std::uint8_t, 16> kDisplayUuid{
        0x4d, 0x41, 0x43, 0x4f, 0x53, 0x41, 0x52, 0x4d,
        0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    };
    for (std::uint8_t b : kDisplayUuid) append_u8(out, b);

    const double dw = static_cast<double>(width);
    const double dh = static_cast<double>(height);
    append_cgrect(out, 0.0, 0.0, dw, dh);
    append_cgrect(out, 0.0, 0.0, dw, dh);
    append_cgrect(out, 0.0, 0.0, dw, dh);
    append_f64(out, 340.0);
    append_f64(out, 212.5);

    std::array<std::uint8_t, 20> flags{};
    flags[0] = 1U;  // builtin
    flags[6] = 1U;  // enabled
    flags[13] = 1U; // is_main
    flags[14] = 1U; // is_online
    for (std::uint8_t f : flags) append_u8(out, f);

    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 1U); // mode_count = 1

    // --- CGSDisplayMode[0] (version = 0) ---
    append_u32(out, 0U);
    append_u32(out, 0U);
    append_u32(out, 1U);
    append_u32(out, 0x00000007U);
    append_f32(out, 1.0f);
    append_f32(out, 60.0f);
    append_u32(out, 0x00000007U);
    append_u32(out, 0U);
    append_u32(out, width);
    append_u32(out, height);
    append_u32(out, 0U);
    append_u32(out, width);
    append_u32(out, height);
    append_u32(out, 0U);
    append_cstr(out, "--------RRRRRRRRGGGGGGGGBBBBBBBB");
    append_u32(out, 4U);
    append_u32(out, 32U);
    append_u32(out, 8U);
    append_u32(out, 3U);
    append_u8(out, 0U);

    append_u32(out, 0U); // current_mode_index
    return out;
}

struct MouseMotion {
    std::uint32_t number{};
    std::int32_t dx{}, dy{};
};

// Encode a macOS 27 SkyLight TokenizedCoding v2 SLSEventRecord (byte-for-byte
// verified against stock CoreGraphics CGEventCreateData / SkyLight _CGSDecodeEventRecord).
[[nodiscard]] std::vector<std::byte> encode_sls_mouse_event(
    std::uint32_t event_type, // IOLLEvent.h: down/up (1-4), moved (5), left/right drag (6-7)
    float screen_x, float screen_y,
    float win_x, float win_y,
    std::uint32_t window_id,
    std::uint32_t under_pointer,
    std::uint32_t buttons,
    MouseMotion motion,
    std::uint64_t timestamp_ns,
    std::uint32_t modifiers) {
    std::vector<std::byte> out;
    out.reserve(248U);
    append_u32_be(out, 2U); // TokenizedCoding version 2 (big-endian)
    const auto tok_u32 = [&](std::uint32_t token, std::uint32_t val) {
        append_u32_be(out, token);
        append_u32_be(out, val);
    };
    tok_u32(0x00014035U, 0U);
    tok_u32(0x00014036U, 0U);
    tok_u32(0x00014037U, event_type);
    append_u32_be(out, 0x0002c038U);
    append_f32_be(out, screen_x);
    append_f32_be(out, screen_y);
    append_u32_be(out, 0x0002c039U);
    append_f32_be(out, win_x);
    append_f32_be(out, win_y);
    append_u32_be(out, 0x0001003aU);
    append_u64_be(out, timestamp_ns);
    tok_u32(0x0001403bU, modifiers);
    tok_u32(0x00014033U, window_id); // SLSEventRecord.window (CGSWindowID)
    tok_u32(0x00014034U, 0U);
    tok_u32(0x0001406aU, 0U);
    tok_u32(0x0001406bU, 0U);
    tok_u32(0x00014007U, 0U);
    tok_u32(0x00014000U, motion.number); // kCGMouseEventNumber
    tok_u32(0x00014001U, 1U); // clickState = 1
    const bool pressed = event_type == 1 || event_type == 3 || event_type == 6 || event_type == 7;
    const bool right = event_type == 3 || event_type == 4 || event_type == 7;
    tok_u32(0x00014002U, pressed ? 0xffU : 0U); // pressure
    tok_u32(0x00014003U, right ? 1U : 0U); // buttonNumber
    tok_u32(0x00014004U, static_cast<std::uint32_t>(motion.dx));
    tok_u32(0x00014005U, static_cast<std::uint32_t>(motion.dy));
    tok_u32(0x00014006U, 0U);
    tok_u32(0x00014059U, 0U);
    tok_u32(0x0001405aU, 0U);
    tok_u32(0x0001405bU, under_pointer); // windowUnderMousePointer
    tok_u32(0x0001405cU, under_pointer); // windowUnderMousePointerThatCanHandleThisEvent
    tok_u32(0x0001406cU, buttons);
    tok_u32(0x0001403cU, 0U);
    append_u32_be(out, 0x0001003dU);
    append_u64_be(out, 0U);
    append_u32_be(out, 0x0001003eU);
    append_u64_be(out, 0U);
    tok_u32(0x0001403fU, 0U);
    return out;
}

[[nodiscard]] std::vector<std::byte> encode_sls_key_event(
    std::uint32_t event_type, // 10=KeyDown, 11=KeyUp
    std::uint32_t keycode,
    std::uint32_t char_code,
    std::uint32_t window_id,
    std::uint64_t timestamp_ns,
    std::uint32_t modifiers) {
    std::vector<std::byte> out;
    out.reserve(208U);
    append_u32_be(out, 2U);
    const auto tok_u32 = [&](std::uint32_t token, std::uint32_t val) {
        append_u32_be(out, token);
        append_u32_be(out, val);
    };
    tok_u32(0x00014035U, 0U);
    tok_u32(0x00014036U, 0U);
    tok_u32(0x00014037U, event_type);
    append_u32_be(out, 0x0002c038U);
    append_f32_be(out, 0.0f);
    append_f32_be(out, 0.0f);
    append_u32_be(out, 0x0002c039U);
    append_f32_be(out, 0.0f);
    append_f32_be(out, 0.0f);
    append_u32_be(out, 0x0001003aU);
    append_u64_be(out, timestamp_ns);
    tok_u32(0x0001403bU, modifiers);
    tok_u32(0x00014033U, window_id); // SLSEventRecord.window (CGSWindowID)
    tok_u32(0x00014034U, 0U);
    tok_u32(0x0001406aU, 0U);
    tok_u32(0x0001406bU, 0U);
    tok_u32(0x00014009U, keycode);
    tok_u32(0x00014008U, 0U);
    tok_u32(0x0001400aU, 0U);
    tok_u32(0x0001404cU, char_code != 0U ? 0xfdU : 0U);
    tok_u32(0x0001404dU, char_code);
    tok_u32(0x0001404eU, char_code);
    tok_u32(0x0001404fU, 0U);
    tok_u32(0x00014050U, 0U);
    tok_u32(0x00014051U, 0U);
    tok_u32(0x0001405bU, window_id);
    tok_u32(0x0001407fU, 0U);
    tok_u32(0x00014080U, 0U);
    append_u32_be(out, 0x00004052U);
    return out;
}

// Encode a macOS 27 TokenizedCoding v2 NSEventTypeAppKitDefined (13) datagram
// (e.g. subtype=1 NSEventSubtypeApplicationActivated so NSApplication sets
// isActive=YES and makes its front window keyWindow for responder-chain actions).
[[nodiscard]] std::vector<std::byte> encode_sls_appkit_event(
    std::uint32_t subtype,
    std::uint32_t window_id,
    std::uint32_t data1,
    std::uint32_t data2,
    std::uint64_t timestamp_ns) {
    std::vector<std::byte> out;
    out.reserve(176U);
    append_u32_be(out, 2U); // TokenizedCoding v2
    const auto tok_u32 = [&](std::uint32_t token, std::uint32_t val) {
        append_u32_be(out, token);
        append_u32_be(out, val);
    };
    tok_u32(0x00014035U, 0U);
    tok_u32(0x00014036U, 0U);
    tok_u32(0x00014037U, 13U); // NX_KITDEFINED / NSEventTypeAppKitDefined
    append_u32_be(out, 0x0002c038U);
    append_f32_be(out, 0.0f);
    append_f32_be(out, 0.0f);
    append_u32_be(out, 0x0002c039U);
    append_f32_be(out, 0.0f);
    append_f32_be(out, 0.0f);
    append_u32_be(out, 0x0001003aU);
    append_u64_be(out, timestamp_ns);
    tok_u32(0x0001403bU, 0U);
    tok_u32(0x00014033U, window_id);
    tok_u32(0x00014034U, 0U);
    tok_u32(0x0001406aU, 0U);
    tok_u32(0x0001406bU, 0U);
    tok_u32(0x00014053U, subtype);
    append_u32_be(out, 0x000f4054U); // 15 u32s compound data
    append_u32_be(out, data1);
    append_u32_be(out, data2);
    for (int i = 0; i < 13; ++i) append_u32_be(out, 0U);
    return out;
}

[[nodiscard]] std::vector<std::byte> encode_sls_scroll_event(
    float screen_x,
    float screen_y,
    float win_x,
    float win_y,
    std::int32_t delta_y,
    std::uint32_t window_id,
    std::uint64_t timestamp_ns,
    std::uint32_t modifiers) {
    std::vector<std::byte> out;
    out.reserve(208U);
    append_u32_be(out, 2U); // TokenizedCoding version 2 (big-endian)
    const auto tok_u32 = [&](std::uint32_t token, std::uint32_t val) {
        append_u32_be(out, token);
        append_u32_be(out, val);
    };
    tok_u32(0x00014035U, 0U);
    tok_u32(0x00014036U, 0U);
    tok_u32(0x00014037U, 22U); // kCGEventScrollWheel
    append_u32_be(out, 0x0002c038U);
    append_f32_be(out, screen_x);
    append_f32_be(out, screen_y);
    append_u32_be(out, 0x0002c039U);
    append_f32_be(out, win_x);
    append_f32_be(out, win_y);
    append_u32_be(out, 0x0001003aU);
    append_u64_be(out, timestamp_ns);
    tok_u32(0x0001403bU, modifiers);
    tok_u32(0x00014033U, window_id); // SLSEventRecord.window
    tok_u32(0x00014034U, 0U);
    tok_u32(0x0001400bU, static_cast<std::uint32_t>(delta_y));          // DeltaAxis1
    tok_u32(0x0001400cU, 0U);                                           // DeltaAxis2
    tok_u32(0x0001400dU, 0U);                                           // DeltaAxis3
    tok_u32(0x00014058U, 1U);                                           // IsContinuous
    // The line, 16.16 and point deltas have independent signed wire ranges.
    // Saturate derived values without changing the original line count.
    const auto scaled = [delta_y](std::int64_t factor) {
        const auto value = std::clamp<std::int64_t>(delta_y * factor, INT32_MIN, INT32_MAX);
        return static_cast<std::uint32_t>(value);
    };
    tok_u32(0x0001405dU, scaled(65536)); // FixedPtDeltaAxis1 (16.16)
    tok_u32(0x0001405eU, 0U);
    tok_u32(0x00014060U, scaled(10));    // PointDeltaAxis1 (px)
    tok_u32(0x00014061U, 0U);                                           // PointDeltaAxis2
    tok_u32(0x0001405bU, window_id);
    tok_u32(0x0001405cU, window_id);
    return out;
}

void blend_pixel(
    std::vector<std::uint8_t>& rgba, std::uint32_t fb_w, std::uint32_t fb_h,
    std::int32_t x, std::int32_t y,
    std::uint8_t sr, std::uint8_t sg, std::uint8_t sb, std::uint8_t sa) noexcept {
    if (x < 0 || y < 0 || static_cast<std::uint32_t>(x) >= fb_w || static_cast<std::uint32_t>(y) >= fb_h || sa == 0U) {
        return;
    }
    const std::size_t idx = (static_cast<std::size_t>(y) * fb_w + static_cast<std::size_t>(x)) * 4U;
    if (sa == 255U) {
        rgba[idx + 0U] = sr;
        rgba[idx + 1U] = sg;
        rgba[idx + 2U] = sb;
        rgba[idx + 3U] = 255U;
        return;
    }
    const std::uint32_t a = sa;
    const std::uint32_t inv = 255U - a;
    rgba[idx + 0U] = static_cast<std::uint8_t>((sr * a + rgba[idx + 0U] * inv + 127U) / 255U);
    rgba[idx + 1U] = static_cast<std::uint8_t>((sg * a + rgba[idx + 1U] * inv + 127U) / 255U);
    rgba[idx + 2U] = static_cast<std::uint8_t>((sb * a + rgba[idx + 2U] * inv + 127U) / 255U);
    rgba[idx + 3U] = 255U;
}

void blend_pixel_premul(
    std::vector<std::uint8_t>& rgba, std::uint32_t fb_w, std::uint32_t fb_h,
    std::int32_t x, std::int32_t y,
    std::uint8_t pr, std::uint8_t pg, std::uint8_t pb, std::uint8_t pa) noexcept {
    if (x < 0 || y < 0 || static_cast<std::uint32_t>(x) >= fb_w || static_cast<std::uint32_t>(y) >= fb_h ||
        (pa == 0U && pr == 0U && pg == 0U && pb == 0U)) {
        return;
    }
    const std::size_t idx = (static_cast<std::size_t>(y) * fb_w + static_cast<std::size_t>(x)) * 4U;
    if (pa == 255U) {
        rgba[idx + 0U] = pr;
        rgba[idx + 1U] = pg;
        rgba[idx + 2U] = pb;
        rgba[idx + 3U] = 255U;
        return;
    }
    const std::uint32_t inv = 255U - pa;
    const auto out_r = static_cast<std::uint32_t>(pr) + (static_cast<std::uint32_t>(rgba[idx + 0U]) * inv + 127U) / 255U;
    const auto out_g = static_cast<std::uint32_t>(pg) + (static_cast<std::uint32_t>(rgba[idx + 1U]) * inv + 127U) / 255U;
    const auto out_b = static_cast<std::uint32_t>(pb) + (static_cast<std::uint32_t>(rgba[idx + 2U]) * inv + 127U) / 255U;
    rgba[idx + 0U] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255U, out_r));
    rgba[idx + 1U] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255U, out_g));
    rgba[idx + 2U] = static_cast<std::uint8_t>(std::min<std::uint32_t>(255U, out_b));
    rgba[idx + 3U] = 255U;
}

struct ClipRect {
    std::int32_t x0{};
    std::int32_t y0{};
    std::int32_t x1{};
    std::int32_t y1{};
    [[nodiscard]] bool empty() const noexcept { return x0 >= x1 || y0 >= y1; }
    [[nodiscard]] ClipRect intersect(const ClipRect& o) const noexcept {
        return {std::max(x0, o.x0), std::max(y0, o.y0), std::min(x1, o.x1), std::min(y1, o.y1)};
    }
};

void fill_rounded_rect_clipped(
    std::vector<std::uint8_t>& rgba, std::uint32_t fb_w, std::uint32_t fb_h,
    const ClipRect& clip,
    std::int32_t rx, std::int32_t ry, std::int32_t rw, std::int32_t rh, std::int32_t rad,
    std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a) noexcept {
    if (rw <= 0 || rh <= 0 || a == 0U || clip.empty()) return;
    rad = std::clamp(rad, 0, std::min(rw, rh) / 2);
    const std::int32_t x0 = std::max<std::int32_t>({0, clip.x0, rx});
    const std::int32_t y0 = std::max<std::int32_t>({0, clip.y0, ry});
    const std::int32_t x1 = std::min<std::int32_t>({static_cast<std::int32_t>(fb_w), clip.x1, rx + rw});
    const std::int32_t y1 = std::min<std::int32_t>({static_cast<std::int32_t>(fb_h), clip.y1, ry + rh});
    for (std::int32_t y = y0; y < y1; ++y) {
        for (std::int32_t x = x0; x < x1; ++x) {
            if (rad > 0) {
                const std::int32_t lx = x - rx;
                const std::int32_t ly = y - ry;
                std::int32_t dx = 0, dy = 0;
                if (lx < rad) dx = rad - lx;
                else if (lx >= rw - rad) dx = lx - (rw - rad - 1);
                if (ly < rad) dy = rad - ly;
                else if (ly >= rh - rad) dy = ly - (rh - rad - 1);
                if (dx * dx + dy * dy > rad * rad) continue;
            }
            blend_pixel(rgba, fb_w, fb_h, x, y, r, g, b, a);
        }
    }
}

void fill_rounded_rect(
    std::vector<std::uint8_t>& rgba, std::uint32_t fb_w, std::uint32_t fb_h,
    std::int32_t rx, std::int32_t ry, std::int32_t rw, std::int32_t rh, std::int32_t rad,
    std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a) noexcept {
    const std::int32_t x0 = std::max<std::int32_t>(0, rx);
    const std::int32_t y0 = std::max<std::int32_t>(0, ry);
    const std::int32_t x1 = std::min<std::int32_t>(static_cast<std::int32_t>(fb_w), rx + rw);
    const std::int32_t y1 = std::min<std::int32_t>(static_cast<std::int32_t>(fb_h), ry + rh);
    for (std::int32_t y = y0; y < y1; ++y) {
        for (std::int32_t x = x0; x < x1; ++x) {
            if (rad > 0) {
                const std::int32_t lx = x - rx;
                const std::int32_t ly = y - ry;
                std::int32_t dx = 0, dy = 0;
                if (lx < rad) dx = rad - lx;
                else if (lx >= rw - rad) dx = lx - (rw - rad - 1);
                if (ly < rad) dy = rad - ly;
                else if (ly >= rh - rad) dy = ly - (rh - rad - 1);
                if (dx * dx + dy * dy > rad * rad) continue;
            }
            blend_pixel(rgba, fb_w, fb_h, x, y, r, g, b, a);
        }
    }
}

void fill_circle(
    std::vector<std::uint8_t>& rgba, std::uint32_t fb_w, std::uint32_t fb_h,
    std::int32_t cx, std::int32_t cy, std::int32_t rad,
    std::uint8_t r, std::uint8_t g, std::uint8_t b) noexcept {
    for (std::int32_t dy = -rad; dy <= rad; ++dy) {
        for (std::int32_t dx = -rad; dx <= rad; ++dx) {
            if (dx * dx + dy * dy <= rad * rad) {
                blend_pixel(rgba, fb_w, fb_h, cx + dx, cy + dy, r, g, b, 255U);
            }
        }
    }
}

struct CaDecodedImage {
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t format{};
    std::uint32_t rowbytes{};
    std::uint32_t obj_flags{};
    bool has_tint{false};
    float tint_r{0.0f};
    float tint_g{0.0f};
    float tint_b{0.0f};
    float tint_a{1.0f};
    std::vector<std::byte> pixels;
};

struct CaLayerNode {
    std::uint64_t layer_id{};
    std::uint64_t last_commit_seq{};
    double pos_x{};
    double pos_y{};
    double bounds_x{};
    double bounds_y{};
    double bounds_w{};
    double bounds_h{};
    double anchor_x{0.5};
    double anchor_y{0.5};
    double z_position{0.0};
    float opacity{1.0f};
    bool hidden{false};
    bool masks_to_bounds{false};
    bool geometry_flipped{false};
    bool has_bg_color{false};
    float bg_r{};
    float bg_g{};
    float bg_b{};
    float bg_a{};
    float corner_radius{};
    float border_width{};
    float border_r{};
    float border_g{};
    float border_b{};
    float border_a{};
    double tx{};
    double ty{};
    double sx{1.0};
    double sy{1.0};
    float mul_r{1.0f};
    float mul_g{1.0f};
    float mul_b{1.0f};
    float mul_a{1.0f};
    bool has_mul_color{false};
    float cc_x{0.0f};
    float cc_y{0.0f};
    float cc_w{1.0f};
    float cc_h{1.0f};
    bool contents_swizzle_rgba{false}; // Ext+0x1a0 bit 0
    std::uint32_t img_obj_flags{0U};
    std::string name;
    bool has_inline_image{false};
    CaDecodedImage inline_image;
    std::uint64_t contents_cache_key{0ULL};
    std::uint32_t surface_id{0U};
    std::vector<std::uint64_t> sublayer_ids;
};

struct ParsedCaLayer {
    double pos_x{};
    double pos_y{};
    double width{};
    double height{};
    std::string label;
};

struct ParsedCaImage {
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t format{};
    std::uint32_t rowbytes{};
    std::int32_t dst_x{};
    std::int32_t dst_y{};
    std::vector<std::byte> pixels;
};

struct WindowRecord {
    std::uint32_t wid{};
    std::uint32_t ca_ctx_id{};
    std::int32_t screen_x{100};
    std::int32_t screen_y{412}; // 800 - (100 + 288)
    std::uint32_t width{420U};
    std::uint32_t height{288U};
    std::string title{"macOS 27 Window"};
    bool has_commit{false};
    bool has_origin{false};
    bool has_explicit_title{false};
    std::uint64_t commit_seq{0ULL};
    std::unordered_map<std::uint64_t, CaLayerNode> layer_tree;
    std::unordered_map<std::uint64_t, CaDecodedImage> cached_images;
    std::unordered_map<std::uint64_t, std::uint32_t> cached_surfaces;
    std::unordered_map<std::uint64_t, std::string> cached_strings;
    std::unordered_map<std::uint32_t, CaDecodedImage> live_iosurfaces;
    std::vector<ParsedCaLayer> retained_layers;
    std::vector<ParsedCaImage> retained_images;
};

struct WindowServerState {
    std::uint32_t next_cid{1U};
    std::uint32_t next_wid{100U};
    std::uint32_t next_ca_ctx_id{1U};
    std::uint64_t next_fence_id{1U};
    std::uint64_t display_generation{1U};
    std::uint32_t display_width{1280U};
    std::uint32_t display_height{800U};
    std::uint64_t event_seq{1U};
    std::uint32_t ca_server_port{};
    std::uint32_t event_shmem_port{};
    std::uint32_t event_notify_port{};
    std::uint32_t display_shmem0_port{};
    std::uint32_t display_shmem1_port{};
    std::uint32_t display_shmem2_port{};
    std::uint32_t client_event_port{};
    std::unordered_map<std::uint32_t, WindowRecord> windows;
    std::vector<std::uint32_t> z_order;
    std::unordered_map<std::uint32_t, std::uint32_t> ca_port_to_ctx_id;
    std::unordered_map<std::uint32_t, std::uint32_t> ca_ctx_to_wid;
    std::uint32_t primary_wid{0U};
    // Keep captures across independent snarf requests. Each button owns its
    // original target until its own mouse-up, even over a different window.
    std::array<std::uint32_t, 2> mouse_capture{};
    // IOLLEvent.h pairs each mouse-up with its original button-down number.
    std::array<std::uint32_t, 2> mouse_numbers{};
    std::uint32_t next_mouse_number{1};
    std::int32_t pointer_x{}, pointer_y{};
    bool have_pointer{};
    unsigned drag_button{};
    bool app_activated{false};
    std::deque<std::vector<std::byte>> pending_datagrams;
    HostFramebufferCallback on_present;
    HostEventPollCallback on_poll_event;

    [[nodiscard]] static bool is_user_window(const WindowRecord& w) noexcept {
        return w.has_origin && !(w.screen_x == 0 && w.screen_y == 0 && !w.has_explicit_title);
    }

    [[nodiscard]] bool is_multiwindow() const noexcept {
        std::size_t visible = 0U;
        for (const auto& [_, win] : windows) {
            if (is_user_window(win)) ++visible;
        }
        return visible >= 2U;
    }

    void raise_window(std::uint32_t wid) {
        if (!windows.contains(wid)) return;
        std::erase(z_order, wid);
        z_order.push_back(wid);
    }

    [[nodiscard]] std::uint32_t key_wid() const noexcept {
        for (auto it = z_order.rbegin(); it != z_order.rend(); ++it) {
            if (const auto w = windows.find(*it); w != windows.end() && is_user_window(w->second)) {
                return *it;
            }
        }
        if (!z_order.empty()) return z_order.back();
        return primary_wid != 0U ? primary_wid : 100U;
    }

    [[nodiscard]] WindowRecord* find_window_for_ca_port(std::uint32_t port) noexcept {
        if (const auto pit = ca_port_to_ctx_id.find(port); pit != ca_port_to_ctx_id.end()) {
            if (const auto wit = ca_ctx_to_wid.find(pit->second); wit != ca_ctx_to_wid.end()) {
                if (const auto win = windows.find(wit->second); win != windows.end()) {
                    return &win->second;
                }
            }
            // In multi-window apps, ignore commits from unbound global/menubar contexts (e.g. ctx_id=1).
            if (is_multiwindow()) return nullptr;
        }
        if (const auto win = windows.find(primary_wid); win != windows.end()) {
            return &win->second;
        }
        return nullptr;
    }

    void send_datagram_ping(MachContext& ctx) const {
        if (client_event_port == 0U) return;
        std::vector<std::byte> ping(24U, std::byte{0});
        // Received Mach message header: msgh_bits local=MACH_MSG_TYPE_PORT_SEND (17),
        // msgh_remote_port=0, msgh_local_port=client_event_port.
        write_u32(ping, 0U, 17U << 8U);
        write_u32(ping, 4U, 24U);
        write_u32(ping, 8U, 0U);
        write_u32(ping, 12U, client_event_port);
        write_u32(ping, 20U, 0U);
        (void)ctx.enqueue_host_reply(client_event_port, std::move(ping), 0U);
    }

    void poll_and_queue_host_events(MachContext& ctx) {
        if (!on_poll_event) return;
        const bool multi = is_multiwindow();

        struct Pointer {
            std::uint32_t target, hit;
            float sx, sy, lx, ly;
        };
        const auto resolve_pointer = [&](std::int32_t ex, std::int32_t ey, std::uint32_t capture) -> Pointer {
            const auto key = key_wid();
            if (!multi) {
                const auto win_it = windows.find(key);
                const float wx0 = win_it != windows.end() ? static_cast<float>(win_it->second.screen_x) : 100.0f;
                const float wy0 = win_it != windows.end() ? static_cast<float>(win_it->second.screen_y) : 412.0f;
                const float lx = static_cast<float>(ex), ly = static_cast<float>(ey);
                return {key, key, wx0 + lx, wy0 + ly, lx, ly};
            }
            // Multi-window desktop mode: (ex, ey) are desktop screen coordinates; hit-test top-to-bottom.
            std::uint32_t hit = 0;
            for (auto it = z_order.rbegin(); it != z_order.rend(); ++it) {
                const auto wit = windows.find(*it);
                if (wit == windows.end() || !is_user_window(wit->second)) continue;
                const auto& w = wit->second;
                const auto dx = static_cast<std::int64_t>(ex) - w.screen_x;
                const auto dy = static_cast<std::int64_t>(ey) - w.screen_y;
                if (dx >= 0 && dx < w.width && dy >= 0 && dy < w.height) {
                    hit = w.wid;
                    break;
                }
            }
            auto target = capture ? windows.find(capture) : windows.end();
            if (target == windows.end()) target = windows.find(hit ? hit : key);
            if (target == windows.end()) {
                const auto x = static_cast<float>(ex), y = static_cast<float>(ey);
                return {key, hit, x, y, x, y};
            }
            const auto& w = target->second;
            return {w.wid, hit, static_cast<float>(ex), static_cast<float>(ey),
                    static_cast<float>(static_cast<std::int64_t>(ex) - w.screen_x),
                    static_cast<float>(static_cast<std::int64_t>(ey) - w.screen_y)};
        };

        bool queued_any = false;
        for (int limit = 0; limit < 16; ++limit) {
            const HostInputEvent ev = on_poll_event(0U);
            if (ev.kind == HostInputEvent::kNone) break;
            if (!app_activated && !windows.empty()) {
                app_activated = true;
                const std::uint64_t act_ts = (++event_seq) * 1000000ULL;
                pending_datagrams.push_back(encode_sls_appkit_event(1U, key_wid(), 0U, 0U, act_ts));
                queued_any = true;
            }
            const std::uint64_t ts = (++event_seq) * 1000000ULL;
            if (ev.kind == HostInputEvent::kMouseDown || ev.kind == HostInputEvent::kMouseUp ||
                ev.kind == HostInputEvent::kMouseMove) {
                const bool down = ev.kind == HostInputEvent::kMouseDown;
                const bool move = ev.kind == HostInputEvent::kMouseMove;
                const auto button = move ? drag_button : (ev.button_or_key == 1U ? 1U : 0U);
                const auto capture = down ? 0U : mouse_capture[button];
                const auto pointer = resolve_pointer(ev.x, ev.y, capture);
                MouseMotion motion{};
                if (move && have_pointer) {
                    const auto delta = [](std::int32_t now, std::int32_t last) {
                        return static_cast<std::int32_t>(std::clamp<std::int64_t>(
                            static_cast<std::int64_t>(now) - last, INT32_MIN, INT32_MAX));
                    };
                    motion.dx = delta(ev.x, pointer_x);
                    motion.dy = delta(ev.y, pointer_y);
                }
                pointer_x = ev.x;
                pointer_y = ev.y;
                have_pointer = true;
                std::uint32_t et = 5; // NX_MOUSEMOVED
                if (down) {
                    et = button ? 3 : 1;
                    if (multi && pointer.hit) raise_window(pointer.hit);
                    mouse_capture[button] = pointer.target;
                    do {
                        mouse_numbers[button] = next_mouse_number;
                        next_mouse_number = next_mouse_number == INT16_MAX ? 1U : next_mouse_number + 1U;
                    } while (mouse_numbers[button] == mouse_numbers[1U - button]);
                    drag_button = button;
                } else if (ev.kind == HostInputEvent::kMouseUp) {
                    et = button ? 4 : 2;
                    mouse_capture[button] = 0;
                    drag_button = mouse_capture[1] ? 1U : 0U;
                } else if (capture) {
                    et = button ? 7 : 6;
                }
                motion.number = mouse_numbers[button];
                if (ev.kind == HostInputEvent::kMouseUp) mouse_numbers[button] = 0;
                const auto buttons = (mouse_capture[0] ? 1U : 0U) | (mouse_capture[1] ? 2U : 0U);
                // SLSEventRecord.windowLocation (token 0x39) uses top-left window coordinates;
                // NSEvent flips it to Cocoa bottom-left via (windowHeight - windowLocation.y).
                pending_datagrams.push_back(encode_sls_mouse_event(et, pointer.sx, pointer.sy, pointer.lx, pointer.ly,
                                                                    pointer.target, pointer.hit, buttons, motion, ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kScroll) {
                const auto pointer = resolve_pointer(ev.x, ev.y, 0);
                const auto dy = static_cast<std::int32_t>(ev.button_or_key);
                pending_datagrams.push_back(encode_sls_scroll_event(pointer.sx, pointer.sy, pointer.lx, pointer.ly,
                                                                     dy, pointer.target, ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kKeyDown || ev.kind == HostInputEvent::kKeyUp) {
                const std::uint32_t et = ev.kind == HostInputEvent::kKeyDown ? 10U : 11U;
                pending_datagrams.push_back(encode_sls_key_event(et, ev.button_or_key, ev.char_code, key_wid(), ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kClose) {
                // Deliver Cmd+Q (keycode 12 = 'q', kCGEventFlagMaskCommand | NX_DEVICELCMDKEYMASK)
                // so unmodified AppKit apps terminate cleanly from [NSApp run].
                const std::uint32_t kw = key_wid();
                pending_datagrams.push_back(encode_sls_key_event(10U, 12U, 'q', kw, ts, 0x00100008U));
                pending_datagrams.push_back(encode_sls_key_event(11U, 12U, 'q', kw, ts + 500000ULL, 0x00100008U));
                queued_any = true;
            }
        }
        if (queued_any) {
            send_datagram_ping(ctx);
        }
    }
};

// Extract port descriptors (type == 0) carried in a complex Mach message header.
[[nodiscard]] std::vector<std::uint32_t> extract_mach_port_descriptors(std::span<const std::byte> msg) {
    std::vector<std::uint32_t> ports;
    if (msg.size() < 28U) return ports;
    const std::uint32_t bits = read_u32(msg, 0U);
    if ((bits & kMachMsgBitsComplex) == 0U) return ports;
    const std::uint32_t count = read_u32(msg, 24U);
    std::size_t off = 28U;
    for (std::uint32_t i = 0U; i < count && off + 12U <= msg.size(); ++i) {
        const auto dtype = std::to_integer<unsigned char>(msg[off + 11U]);
        if (dtype == 0U) {
            ports.push_back(read_u32(msg, off));
            off += 12U;
        } else {
            off += 16U;
        }
    }
    return ports;
}

bool decode_ca_pixel(
    const CaDecodedImage& img,
    std::uint32_t x,
    std::uint32_t y,
    std::uint8_t& out_r,
    std::uint8_t& out_g,
    std::uint8_t& out_b,
    std::uint8_t& out_a,
    bool& out_premul) noexcept {
    const std::size_t row_off = static_cast<std::size_t>(y) * img.rowbytes;
    if (row_off >= img.pixels.size()) return false;
    const std::span<const std::byte> px{img.pixels};
    out_premul = true;
    switch (img.format) {
    case 0U: // ARGB8888 (host-order 0xAARRGGBB -> LE bytes [B, G, R, A])
    case 1U: // BGRA8888 ([B, G, R, A])
    case 2U: // XRGB8888 ([B, G, R, X], opaque)
    case 3U: // BGRX8888 ([B, G, R, X], opaque)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
        if (p + 3U >= img.pixels.size()) return false;
        out_b = std::to_integer<std::uint8_t>(px[p + 0U]);
        out_g = std::to_integer<std::uint8_t>(px[p + 1U]);
        out_r = std::to_integer<std::uint8_t>(px[p + 2U]);
        out_a = (img.format == 2U || img.format == 3U) ? 255U : std::to_integer<std::uint8_t>(px[p + 3U]);
        return true;
    }
    case 9U: // A8 (monochrome alpha mask with optional Texture+0x48 RGBA tint)
    {
        const std::size_t p = row_off + x;
        if (p >= img.pixels.size()) return false;
        const float mask = static_cast<float>(std::to_integer<std::uint8_t>(px[p])) / 255.0f;
        if (img.has_tint) {
            out_r = float_to_u8(img.tint_r);
            out_g = float_to_u8(img.tint_g);
            out_b = float_to_u8(img.tint_b);
            out_a = float_to_u8(img.tint_a * mask);
        } else {
            out_r = 0U;
            out_g = 0U;
            out_b = 0U;
            out_a = std::to_integer<std::uint8_t>(px[p]);
        }
        out_premul = false;
        return true;
    }
    case 10U: // L8 (grayscale)
    {
        const std::size_t p = row_off + x;
        if (p >= img.pixels.size()) return false;
        const auto l = std::to_integer<std::uint8_t>(px[p]);
        out_r = out_g = out_b = l;
        out_a = 255U;
        return true;
    }
    case 11U: // RGBA8
    case 12U: // RGBX8
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
        if (p + 3U >= img.pixels.size()) return false;
        out_r = std::to_integer<std::uint8_t>(px[p + 0U]);
        out_g = std::to_integer<std::uint8_t>(px[p + 1U]);
        out_b = std::to_integer<std::uint8_t>(px[p + 2U]);
        out_a = (img.format == 12U) ? 255U : std::to_integer<std::uint8_t>(px[p + 3U]);
        return true;
    }
    case 13U: // RGBAh (4x FP16 half-float premultiplied extended-sRGB)
    case 17U: // RGBXh (4x FP16 half-float opaque)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 8U;
        if (p + 7U >= img.pixels.size()) return false;
        out_r = float_to_u8(fp16_to_f32(read_u16(px, p + 0U)));
        out_g = float_to_u8(fp16_to_f32(read_u16(px, p + 2U)));
        out_b = float_to_u8(fp16_to_f32(read_u16(px, p + 4U)));
        out_a = (img.format == 17U) ? 255U : float_to_u8(fp16_to_f32(read_u16(px, p + 6U)));
        return true;
    }
    case 14U: // RGBAf (4x float32)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 16U;
        if (p + 15U >= img.pixels.size()) return false;
        out_r = float_to_u8(read_f32(px, p + 0U));
        out_g = float_to_u8(read_f32(px, p + 4U));
        out_b = float_to_u8(read_f32(px, p + 8U));
        out_a = float_to_u8(read_f32(px, p + 12U));
        return true;
    }
    case 15U: // ABGR8
    case 16U: // XBGR8
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
        if (p + 3U >= img.pixels.size()) return false;
        out_r = std::to_integer<std::uint8_t>(px[p + 0U]);
        out_g = std::to_integer<std::uint8_t>(px[p + 1U]);
        out_b = std::to_integer<std::uint8_t>(px[p + 2U]);
        out_a = (img.format == 16U) ? 255U : std::to_integer<std::uint8_t>(px[p + 3U]);
        return true;
    }
    case 18U: // LA8
    case 19U: // LX8
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 2U;
        if (p + 1U >= img.pixels.size()) return false;
        const auto l = std::to_integer<std::uint8_t>(px[p + 0U]);
        out_r = out_g = out_b = l;
        out_a = (img.format == 19U) ? 255U : std::to_integer<std::uint8_t>(px[p + 1U]);
        return true;
    }
    case 21U: // RGBA16
    case 22U: // RGBX16
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 8U;
        if (p + 7U >= img.pixels.size()) return false;
        out_r = static_cast<std::uint8_t>(read_u16(px, p + 0U) >> 8U);
        out_g = static_cast<std::uint8_t>(read_u16(px, p + 2U) >> 8U);
        out_b = static_cast<std::uint8_t>(read_u16(px, p + 4U) >> 8U);
        out_a = (img.format == 22U) ? 255U : static_cast<std::uint8_t>(read_u16(px, p + 6U) >> 8U);
        return true;
    }
    case 23U: // Ah (FP16 alpha mask)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 2U;
        if (p + 1U >= img.pixels.size()) return false;
        const float mask = std::clamp(fp16_to_f32(read_u16(px, p)), 0.0f, 1.0f);
        if (img.has_tint) {
            out_r = float_to_u8(img.tint_r);
            out_g = float_to_u8(img.tint_g);
            out_b = float_to_u8(img.tint_b);
            out_a = float_to_u8(img.tint_a * mask);
        } else {
            out_r = 0U; out_g = 0U; out_b = 0U;
            out_a = float_to_u8(mask);
        }
        out_premul = false;
        return true;
    }
    case 25U: // Lh (FP16 luminance)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 2U;
        if (p + 1U >= img.pixels.size()) return false;
        const auto l = float_to_u8(fp16_to_f32(read_u16(px, p)));
        out_r = out_g = out_b = l;
        out_a = 255U;
        return true;
    }
    case 28U: // LAh (2x FP16)
    {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
        if (p + 3U >= img.pixels.size()) return false;
        const auto l = float_to_u8(fp16_to_f32(read_u16(px, p + 0U)));
        out_r = out_g = out_b = l;
        out_a = float_to_u8(fp16_to_f32(read_u16(px, p + 2U)));
        return true;
    }
    default: {
        const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
        if (p + 3U >= img.pixels.size()) return false;
        out_b = std::to_integer<std::uint8_t>(px[p + 0U]);
        out_g = std::to_integer<std::uint8_t>(px[p + 1U]);
        out_r = std::to_integer<std::uint8_t>(px[p + 2U]);
        out_a = std::to_integer<std::uint8_t>(px[p + 3U]);
        return true;
    }
    }
}

void blit_ca_image_clipped(
    HostFramebuffer& fb,
    const CaDecodedImage& img,
    std::int32_t dst_x,
    std::int32_t dst_y,
    std::int32_t dst_w,
    std::int32_t dst_h,
    std::int32_t corner_rad,
    const ClipRect& clip,
    float eff_alpha) noexcept {
    if (img.width == 0U || img.height == 0U || dst_w <= 0 || dst_h <= 0 || clip.empty() || eff_alpha <= 0.001f) {
        return;
    }
    const std::int32_t x0 = std::max<std::int32_t>({0, clip.x0, dst_x});
    const std::int32_t y0 = std::max<std::int32_t>({0, clip.y0, dst_y});
    const std::int32_t x1 = std::min<std::int32_t>({static_cast<std::int32_t>(fb.width), clip.x1, dst_x + dst_w});
    const std::int32_t y1 = std::min<std::int32_t>({static_cast<std::int32_t>(fb.height), clip.y1, dst_y + dst_h});
    if (x0 >= x1 || y0 >= y1) return;

    const std::int32_t rad = std::clamp(corner_rad, 0, std::min(dst_w, dst_h) / 2);
    const std::uint32_t alpha_scale = static_cast<std::uint32_t>(std::lround(std::clamp(eff_alpha, 0.0f, 1.0f) * 255.0f));
    const bool one_to_one = (static_cast<std::int32_t>(img.width) == dst_w &&
                             static_cast<std::int32_t>(img.height) == dst_h);

    for (std::int32_t py = y0; py < y1; ++py) {
        const std::int32_t ly = py - dst_y;
        const std::uint32_t sy = one_to_one
            ? static_cast<std::uint32_t>(ly)
            : std::min<std::uint32_t>(
                  img.height - 1U,
                  static_cast<std::uint32_t>((static_cast<std::int64_t>(ly) * img.height) / dst_h));
        for (std::int32_t px = x0; px < x1; ++px) {
            const std::int32_t lx = px - dst_x;
            if (rad > 0) {
                std::int32_t dx = 0, dy = 0;
                if (lx < rad) dx = rad - lx;
                else if (lx >= dst_w - rad) dx = lx - (dst_w - rad - 1);
                if (ly < rad) dy = rad - ly;
                else if (ly >= dst_h - rad) dy = ly - (dst_h - rad - 1);
                if (dx * dx + dy * dy > rad * rad) continue;
            }
            const std::uint32_t sx = one_to_one
                ? static_cast<std::uint32_t>(lx)
                : std::min<std::uint32_t>(
                      img.width - 1U,
                      static_cast<std::uint32_t>((static_cast<std::int64_t>(lx) * img.width) / dst_w));
            std::uint8_t r = 0U, g = 0U, b = 0U, a = 0U;
            bool premul = true;
            if (!decode_ca_pixel(img, sx, sy, r, g, b, a, premul)) continue;
            if (alpha_scale < 255U) {
                a = static_cast<std::uint8_t>((static_cast<std::uint32_t>(a) * alpha_scale + 127U) / 255U);
                if (premul) {
                    r = static_cast<std::uint8_t>((static_cast<std::uint32_t>(r) * alpha_scale + 127U) / 255U);
                    g = static_cast<std::uint8_t>((static_cast<std::uint32_t>(g) * alpha_scale + 127U) / 255U);
                    b = static_cast<std::uint8_t>((static_cast<std::uint32_t>(b) * alpha_scale + 127U) / 255U);
                }
            }
            if (premul) {
                blend_pixel_premul(fb.rgba, fb.width, fb.height, px, py, r, g, b, a);
            } else {
                blend_pixel(fb.rgba, fb.width, fb.height, px, py, r, g, b, a);
            }
        }
    }
}

[[nodiscard]] std::uint64_t find_ca_root_layer(const WindowRecord& win);

[[nodiscard]] bool find_tree_layer_rect_by_size(
    const WindowRecord& win,
    std::uint64_t layer_id,
    double origin_x,
    double origin_y,
    double parent_bx,
    double parent_by,
    double parent_h,
    double parent_sx,
    double parent_sy,
    bool parent_flipped,
    std::uint32_t target_w,
    std::uint32_t target_h,
    int depth,
    std::unordered_set<std::uint64_t>& visited,
    std::int32_t& out_x,
    std::int32_t& out_y) {
    if (depth > 64 || !visited.insert(layer_id).second) return false;
    const auto it = win.layer_tree.find(layer_id);
    if (it == win.layer_tree.end()) return false;
    const CaLayerNode& node = it->second;
    const double local_w = node.bounds_w * std::abs(node.sx);
    const double local_h = node.bounds_h * std::abs(node.sy);
    const double cum_sx = parent_sx * std::abs(node.sx);
    const double cum_sy = parent_sy * std::abs(node.sy);
    const double eff_w = node.bounds_w * cum_sx;
    const double eff_h = node.bounds_h * cum_sy;
    double win_x = origin_x;
    double win_y = origin_y;
    if (depth == 0) {
        win_y = origin_y + parent_h - eff_h;
    } else {
        const double local_x = node.pos_x + node.tx - node.anchor_x * local_w - parent_bx;
        const double local_y = node.pos_y + node.ty - node.anchor_y * local_h - parent_by;
        win_x = origin_x + local_x * parent_sx;
        win_y = parent_flipped
            ? (origin_y + local_y * parent_sy)
            : (origin_y + parent_h - (local_y * parent_sy + eff_h));
    }
    const bool child_flipped = parent_flipped ^ node.geometry_flipped;
    // Prefer deepest matching descendant (e.g., CAMetalLayer inside NSView container).
    for (const std::uint64_t cid : node.sublayer_ids) {
        if (find_tree_layer_rect_by_size(
                win, cid, win_x, win_y, node.bounds_x, node.bounds_y, eff_h,
                cum_sx, cum_sy, child_flipped, target_w, target_h, depth + 1, visited, out_x, out_y)) {
            return true;
        }
    }
    if (static_cast<std::uint32_t>(std::lround(eff_w)) == target_w &&
        static_cast<std::uint32_t>(std::lround(eff_h)) == target_h) {
        out_x = static_cast<std::int32_t>(std::lround(win_x));
        out_y = static_cast<std::int32_t>(std::lround(win_y));
        return true;
    }
    return false;
}

void refresh_iosurface_images(
    WindowRecord& win,
    MachContext& ctx,
    GuestAddressSpace& address_space,
    std::span<const std::uint32_t> attached_ports) {
    std::vector<MachContext::GuestIoSurfaceEntry> surfaces_to_composite;
    const auto add_surface = [&](const MachContext::GuestIoSurfaceEntry& s) {
        for (const auto& existing : surfaces_to_composite) {
            if (existing.surface_id == s.surface_id) return;
        }
        surfaces_to_composite.push_back(s);
    };
    for (const std::uint32_t port : attached_ports) {
        if (const auto surf = ctx.guest_iosurface_for_port(port)) add_surface(*surf);
    }
    for (const std::uint32_t sid : ctx.presented_iosurfaces()) {
        if (const auto surf = ctx.guest_iosurface(sid)) add_surface(*surf);
    }
    for (const auto& [_, node] : win.layer_tree) {
        if (node.surface_id != 0U) {
            if (const auto surf = ctx.guest_iosurface(node.surface_id)) add_surface(*surf);
        }
    }
    const std::uint64_t root_id = find_ca_root_layer(win);
    for (const auto& surf_val : surfaces_to_composite) {
        const auto* surf = &surf_val;
        if (surf->guest_address == 0U || surf->width == 0U || surf->height == 0U ||
            surf->bytes_per_row < surf->width * 4U) {
            continue;
        }
        const std::size_t need = static_cast<std::size_t>(surf->bytes_per_row) * surf->height;
        if (need == 0U || need > 16U * 1024U * 1024U) continue;
        std::vector<std::byte> px_data(need);
        if (!address_space.read(surf->guest_address, px_data)) continue;

        CaDecodedImage decoded{};
        decoded.width = surf->width;
        decoded.height = surf->height;
        decoded.format = (surf->pixel_format == 0x52474241U /* 'RGBA' */) ? 11U /* RGBA8 */ : 1U /* BGRA8888 */;
        decoded.rowbytes = surf->bytes_per_row;
        decoded.pixels = px_data;
        win.live_iosurfaces[surf->surface_id] = std::move(decoded);

        bool owned_by_tree = false;
        for (const auto& [_, node] : win.layer_tree) {
            if (node.surface_id == surf->surface_id) {
                owned_by_tree = true;
                break;
            }
        }
        if (owned_by_tree) continue;

        ParsedCaImage img{};
        img.width = surf->width;
        img.height = surf->height;
        img.format = (surf->pixel_format == 0x52474241U /* 'RGBA' */) ? 11U : 1U;
        img.rowbytes = surf->bytes_per_row;
        img.dst_x = -1;
        img.dst_y = -1;
        if (root_id != 0ULL) {
            std::unordered_set<std::uint64_t> visited;
            (void)find_tree_layer_rect_by_size(
                win, root_id, 0.0, 0.0, 0.0, 0.0, static_cast<double>(win.height),
                1.0, 1.0, false, surf->width, surf->height, 0, visited, img.dst_x, img.dst_y);
        }
        for (int pass = 0; pass < 2 && img.dst_x < 0; ++pass) {
            for (const auto& rl : win.retained_layers) {
                if (pass == 0 && rl.label.empty()) continue;
                if (static_cast<std::uint32_t>(std::lround(rl.width)) == surf->width &&
                    static_cast<std::uint32_t>(std::lround(rl.height)) == surf->height) {
                    img.dst_x = static_cast<std::int32_t>(std::lround(rl.pos_x));
                    img.dst_y = static_cast<std::int32_t>(win.height) -
                        static_cast<std::int32_t>(std::lround(rl.pos_y + rl.height));
                    break;
                }
            }
        }
        // Only keep unattached IOSurface images when they match a real layer position (skip orphan/stale ones at -1,-1).
        if (img.dst_x < 0) continue;
        img.pixels = std::move(px_data);
        bool replaced = false;
        for (auto& existing : win.retained_images) {
            if (existing.dst_x == img.dst_x && existing.dst_y == img.dst_y &&
                existing.width == img.width && existing.height == img.height) {
                existing.format = img.format;
                existing.rowbytes = img.rowbytes;
                existing.pixels = std::move(img.pixels);
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            win.retained_images.push_back(std::move(img));
            if (win.retained_images.size() > 32U) {
                win.retained_images.erase(win.retained_images.begin());
            }
        }
    }
}

[[nodiscard]] std::uint64_t make_ca_cache_key(std::uint64_t raw_id, std::uint32_t seq) noexcept {
    // Combine the 64-bit slid object pointer with the 32-bit monotonic sequence number
    // so recycled heap addresses in subsequent commits never alias stale cached images!
    return raw_id ^ (static_cast<std::uint64_t>(seq) * 0x9e3779b97f4a7c15ULL);
}

[[nodiscard]] std::size_t ca_image_bpp(std::uint8_t fmt) noexcept {
    static constexpr std::uint8_t kBpp[38] = {
        4, 4, 4, 4, 2, 2, 2, 2, 1, 1, 1, 4, 4, 8, 16, 4,
        4, 8, 2, 2, 2, 8, 8, 2, 4, 2, 4, 4, 4, 4, 4, 4,
        4, 4, 8, 5, 8, 8,
    };
    return fmt < 38U ? kBpp[fmt] : 4U;
}

[[nodiscard]] std::size_t count_ca_descendants(
    const WindowRecord& win,
    std::uint64_t lid,
    std::unordered_set<std::uint64_t>& seen,
    int depth) {
    if (depth > 48 || !seen.insert(lid).second) return 0U;
    const auto it = win.layer_tree.find(lid);
    if (it == win.layer_tree.end()) return 0U;
    std::size_t total = 1U;
    for (std::uint64_t cid : it->second.sublayer_ids) {
        total += count_ca_descendants(win, cid, seen, depth + 1);
    }
    return total;
}

[[nodiscard]] std::uint64_t find_ca_root_layer(const WindowRecord& win) {
    if (win.layer_tree.empty()) return 0ULL;
    std::unordered_set<std::uint64_t> referenced_children;
    referenced_children.reserve(win.layer_tree.size());
    for (const auto& [_, node] : win.layer_tree) {
        for (std::uint64_t cid : node.sublayer_ids) {
            referenced_children.insert(cid);
        }
    }
    std::uint64_t best_id = 0ULL;
    double best_score = -1.0;
    for (const auto& [lid, node] : win.layer_tree) {
        if (referenced_children.contains(lid)) continue;
        std::unordered_set<std::uint64_t> seen;
        const std::size_t reach = count_ca_descendants(win, lid, seen, 0);
        double score = static_cast<double>(reach) * 1e7 + node.bounds_w * node.bounds_h;
        if (node.name == "NSCGSWindow" || node.name == "NSThemeFrame") score += 5e9;
        if (score > best_score) {
            best_score = score;
            best_id = lid;
        }
    }
    return best_id;
}

void render_ca_layer_node(
    HostFramebuffer& fb,
    const WindowRecord& win,
    std::uint64_t layer_id,
    double origin_x,
    double origin_y,
    double parent_bx,
    double parent_by,
    double parent_h,
    double parent_sx,
    double parent_sy,
    bool parent_flipped,
    const ClipRect& parent_clip,
    float parent_alpha,
    int depth,
    std::unordered_set<std::uint64_t>& visited) {
    if (depth > 64 || parent_clip.empty() || parent_alpha <= 0.001f) return;
    if (!visited.insert(layer_id).second) return;
    const auto it = win.layer_tree.find(layer_id);
    if (it == win.layer_tree.end()) return;
    const CaLayerNode& node = it->second;
    if (node.hidden || node.opacity <= 0.001f) return;

    const float eff_alpha = parent_alpha * node.opacity;
    const double local_w = node.bounds_w * std::abs(node.sx);
    const double local_h = node.bounds_h * std::abs(node.sy);
    const double cum_sx = parent_sx * std::abs(node.sx);
    const double cum_sy = parent_sy * std::abs(node.sy);
    const double eff_w = node.bounds_w * cum_sx;
    const double eff_h = node.bounds_h * cum_sy;

    double win_x = origin_x;
    double win_y = origin_y;
    if (depth == 0) {
        // CoreAnimation root layer origin is bottom-left of the window (base_y + parent_h).
        // A 0x0 wrapper root sits at y = base_y + wh so its Cocoa-origin child at pos=(0,0) lands at y = base_y!
        win_x = origin_x;
        win_y = origin_y + parent_h - eff_h;
    } else {
        const double local_x = node.pos_x + node.tx - node.anchor_x * local_w - parent_bx;
        const double local_y = node.pos_y + node.ty - node.anchor_y * local_h - parent_by;
        win_x = origin_x + local_x * parent_sx;
        win_y = parent_flipped
            ? (origin_y + local_y * parent_sy)
            : (origin_y + parent_h - (local_y * parent_sy + eff_h));
    }

    const auto rx = static_cast<std::int32_t>(std::lround(win_x));
    const auto ry = static_cast<std::int32_t>(std::lround(win_y));
    const auto rw = static_cast<std::int32_t>(std::lround(eff_w));
    const auto rh = static_cast<std::int32_t>(std::lround(eff_h));
    const auto rad = static_cast<std::int32_t>(std::lround(node.corner_radius));

    ClipRect node_clip = parent_clip;
    if (node.masks_to_bounds && rw >= 0 && rh >= 0) {
        node_clip = parent_clip.intersect({rx, ry, rx + rw, ry + rh});
    }

    // 1. Layer backgroundColor (skip opaque clear/zero-alpha or uncolored root layers).
    if (node.has_bg_color && node.bg_a > 0.001f && rw > 0 && rh > 0) {
        const auto ba = float_to_u8(node.bg_a * eff_alpha);
        if (ba > 0U) {
            fill_rounded_rect_clipped(
                fb.rgba, fb.width, fb.height, parent_clip, rx, ry, rw, rh, rad,
                float_to_u8(node.bg_r), float_to_u8(node.bg_g), float_to_u8(node.bg_b), ba);
        }
    }

    // 2. Layer contents (inline Image, cached Image, or live IOSurface).
    const CaDecodedImage* content_img = nullptr;
    if (node.surface_id != 0U) {
        if (const auto sit = win.live_iosurfaces.find(node.surface_id); sit != win.live_iosurfaces.end()) {
            content_img = &sit->second;
        }
    }
    if (content_img == nullptr && node.has_inline_image && !node.inline_image.pixels.empty()) {
        content_img = &node.inline_image;
    }
    if (content_img == nullptr && node.contents_cache_key != 0ULL) {
        if (const auto cit = win.cached_images.find(node.contents_cache_key); cit != win.cached_images.end()) {
            content_img = &cit->second;
        } else if (const auto csit = win.cached_surfaces.find(node.contents_cache_key); csit != win.cached_surfaces.end()) {
            if (const auto lit = win.live_iosurfaces.find(csit->second); lit != win.live_iosurfaces.end()) {
                content_img = &lit->second;
            }
        }
    }
    if (content_img != nullptr) {
        const std::int32_t draw_w = rw > 0 ? rw : static_cast<std::int32_t>(content_img->width);
        const std::int32_t draw_h = rh > 0 ? rh : static_cast<std::int32_t>(content_img->height);
        blit_ca_image_clipped(
            fb, *content_img, rx, ry, draw_w, draw_h,
            node.masks_to_bounds ? rad : 0, parent_clip, eff_alpha);
    }

    // 3. Layer borderWidth / borderColor (thin 1-2px outline).
    if (node.border_width >= 0.5f && node.border_a > 0.001f && rw >= 2 && rh >= 2) {
        const auto ba = float_to_u8(node.border_a * eff_alpha);
        const auto br = float_to_u8(node.border_r);
        const auto bg = float_to_u8(node.border_g);
        const auto bb = float_to_u8(node.border_b);
        const std::int32_t bw_px = std::clamp<std::int32_t>(static_cast<std::int32_t>(std::lround(node.border_width)), 1, 4);
        fill_rounded_rect_clipped(fb.rgba, fb.width, fb.height, parent_clip, rx, ry, rw, bw_px, 0, br, bg, bb, ba);
        fill_rounded_rect_clipped(fb.rgba, fb.width, fb.height, parent_clip, rx, ry + rh - bw_px, rw, bw_px, 0, br, bg, bb, ba);
        fill_rounded_rect_clipped(fb.rgba, fb.width, fb.height, parent_clip, rx, ry, bw_px, rh, 0, br, bg, bb, ba);
        fill_rounded_rect_clipped(fb.rgba, fb.width, fb.height, parent_clip, rx + rw - bw_px, ry, bw_px, rh, 0, br, bg, bb, ba);
    }

    // 4. Recurse into sublayers sorted stably by CoreAnimation zPosition (back-to-front).
    const bool child_flipped = parent_flipped ^ node.geometry_flipped;
    if (node.sublayer_ids.size() <= 1U) {
        for (const std::uint64_t cid : node.sublayer_ids) {
            render_ca_layer_node(
                fb, win, cid, win_x, win_y, node.bounds_x, node.bounds_y, eff_h,
                cum_sx, cum_sy, child_flipped, node_clip, eff_alpha, depth + 1, visited);
        }
    } else {
        std::vector<std::uint64_t> ordered = node.sublayer_ids;
        const auto z_of = [&](std::uint64_t cid) -> double {
            const auto cit = win.layer_tree.find(cid);
            return cit != win.layer_tree.end() ? cit->second.z_position : 0.0;
        };
        std::stable_sort(ordered.begin(), ordered.end(), [&](std::uint64_t a, std::uint64_t b) {
            return z_of(a) < z_of(b);
        });
        for (const std::uint64_t cid : ordered) {
            render_ca_layer_node(
                fb, win, cid, win_x, win_y, node.bounds_x, node.bounds_y, eff_h,
                cum_sx, cum_sy, child_flipped, node_clip, eff_alpha, depth + 1, visited);
        }
    }
    visited.erase(layer_id);
}

void draw_window_into_framebuffer(
    HostFramebuffer& fb,
    const WindowRecord& win,
    std::int32_t base_x,
    std::int32_t base_y,
    bool active,
    bool draw_shadow) {
    const auto ww = static_cast<std::int32_t>(win.width);
    const auto wh = static_cast<std::int32_t>(win.height);
    if (draw_shadow) {
        // Subtle macOS window drop shadow + 1px border ring
        fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x - 2, base_y + 2, ww + 6, wh + 6, 8, 24U, 28U, 36U, 48U);
        fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x - 1, base_y - 1, ww + 2, wh + 2, 6, 178U, 180U, 188U, 255U);
    }
    // Base macOS Aqua window surface (#ECECEF)
    fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x, base_y, ww, wh, 0, 236U, 236U, 239U, 255U);
    // Titlebar band (top 28px) + hairline divider
    const std::uint8_t tb_r = active ? 226U : 236U;
    const std::uint8_t tb_g = active ? 226U : 236U;
    const std::uint8_t tb_b = active ? 232U : 240U;
    fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x, base_y, ww, 28, 0, tb_r, tb_g, tb_b, 255U);
    fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x, base_y + 28, ww, 1, 0, 200U, 200U, 208U, 255U);
    // macOS traffic-light window controls (vivid when key/active, muted gray when background)
    if (active) {
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 16, base_y + 14, 6, 255U, 95U, 86U);
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 36, base_y + 14, 6, 255U, 189U, 46U);
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 56, base_y + 14, 6, 39U, 201U, 63U);
    } else {
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 16, base_y + 14, 6, 200U, 200U, 205U);
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 36, base_y + 14, 6, 200U, 200U, 205U);
        fill_circle(fb.rgba, fb.width, fb.height, base_x + 56, base_y + 14, 6, 200U, 200U, 205U);
    }

    const ClipRect win_clip{base_x, base_y, base_x + ww, base_y + wh};
    const std::uint64_t root_id = find_ca_root_layer(win);
    if (root_id != 0ULL) {
        // Render real hierarchical CoreAnimation layer tree!
        std::unordered_set<std::uint64_t> visited;
        render_ca_layer_node(
            fb, win, root_id,
            static_cast<double>(base_x), static_cast<double>(base_y),
            0.0, 0.0, static_cast<double>(wh),
            1.0, 1.0, false /* Cocoa bottom-up root */, win_clip, 1.0f, 0, visited);

        // Also composite any unattached live IOSurfaces (e.g., presented CAMetalLayer before Surface bind).
        for (const auto& img : win.retained_images) {
            CaDecodedImage tmp{};
            tmp.width = img.width;
            tmp.height = img.height;
            tmp.format = img.format;
            tmp.rowbytes = img.rowbytes;
            tmp.pixels = img.pixels;
            const std::int32_t ox = img.dst_x >= 0 ? img.dst_x : 0;
            const std::int32_t oy = img.dst_y >= 0 ? img.dst_y : 0;
            blit_ca_image_clipped(fb, tmp, base_x + ox, base_y + oy,
                                  static_cast<std::int32_t>(img.width),
                                  static_cast<std::int32_t>(img.height), 0, win_clip, 1.0f);
        }
        return;
    }

    // Fallback when commit contained flat layers without SET_OBJECT tree IDs.
    for (const auto& layer : win.retained_layers) {
        if (layer.width >= static_cast<double>(win.width) - 2.0 &&
            layer.height >= static_cast<double>(win.height) - 32.0) {
            continue;
        }
        if (layer.label == "NSButton" || layer.label == "NSTextField") {
            const std::int32_t bx = static_cast<std::int32_t>(std::lround(layer.pos_x));
            const std::int32_t by = wh - static_cast<std::int32_t>(std::lround(layer.pos_y + layer.height));
            const std::int32_t bw = static_cast<std::int32_t>(std::lround(layer.width));
            const std::int32_t bh = static_cast<std::int32_t>(std::lround(layer.height));
            if (by >= 28 && by + bh <= wh) {
                const bool is_tf = layer.label == "NSTextField";
                fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x + bx, base_y + by, bw, bh, is_tf ? 4 : 6,
                                  is_tf ? 160U : 174U, is_tf ? 164U : 176U, is_tf ? 174U : 184U, 255U);
                fill_rounded_rect(fb.rgba, fb.width, fb.height, base_x + bx + 1, base_y + by + 1, bw - 2, bh - 2,
                                  is_tf ? 3 : 5, is_tf ? 255U : 250U, is_tf ? 255U : 250U, is_tf ? 255U : 252U, 255U);
            }
        }
    }
    for (const auto& img : win.retained_images) {
        std::int32_t ox = img.dst_x;
        std::int32_t oy = img.dst_y;
        if (img.format == 9U && img.height <= 32U && (ox < 0 || oy < 0 || oy > wh)) {
            ox = std::max<std::int32_t>(72, (ww - static_cast<std::int32_t>(img.width)) / 2);
            oy = std::max<std::int32_t>(2, (28 - static_cast<std::int32_t>(img.height)) / 2);
        } else if (ox < 0 || oy < 0) {
            ox = 0;
            oy = 0;
        }
        CaDecodedImage tmp{};
        tmp.width = img.width;
        tmp.height = img.height;
        tmp.format = img.format;
        tmp.rowbytes = img.rowbytes;
        tmp.pixels = img.pixels;
        blit_ca_image_clipped(fb, tmp, base_x + ox, base_y + oy,
                              static_cast<std::int32_t>(img.width),
                              static_cast<std::int32_t>(img.height), 0, win_clip, 1.0f);
    }
}

void present_desktop_framebuffer(WindowServerState& state) {
    if (!state.on_present) return;
    if (!state.is_multiwindow()) {
        std::uint32_t chosen_wid = 0U;
        for (auto it = state.z_order.rbegin(); it != state.z_order.rend(); ++it) {
            if (const auto w = state.windows.find(*it);
                w != state.windows.end() && w->second.has_commit && WindowServerState::is_user_window(w->second)) {
                chosen_wid = *it;
                break;
            }
        }
        if (chosen_wid == 0U) {
            for (auto it = state.z_order.rbegin(); it != state.z_order.rend(); ++it) {
                if (const auto w = state.windows.find(*it); w != state.windows.end() && w->second.has_commit) {
                    chosen_wid = *it;
                    break;
                }
            }
        }
        if (chosen_wid == 0U) chosen_wid = state.key_wid();
        const auto it = state.windows.find(chosen_wid);
        if (it == state.windows.end()) return;
        const auto& win = it->second;
        HostFramebuffer fb{};
        fb.width = std::clamp(win.width, 64U, 1920U);
        fb.height = std::clamp(win.height, 64U, 1200U);
        fb.stride = fb.width * 4U;
        fb.title = win.title.empty() ? "macOS 27 SkyLight Window" : win.title;
        fb.rgba.assign(static_cast<std::size_t>(fb.stride) * fb.height, 255U);
        draw_window_into_framebuffer(fb, win, 0, 0, true, false);
        state.on_present(std::move(fb));
        return;
    }

    // Multi-window macOS desktop compositor: render all windows in z-order at exact screen coordinates!
    std::uint32_t max_x = 800U;
    std::uint32_t max_y = 480U;
    for (const std::uint32_t wid : state.z_order) {
        const auto it = state.windows.find(wid);
        if (it == state.windows.end() || !WindowServerState::is_user_window(it->second)) continue;
        const auto& w = it->second;
        if (w.screen_x >= 0) {
            max_x = std::max(max_x, static_cast<std::uint32_t>(w.screen_x) + w.width + 48U);
        }
        if (w.screen_y >= 0) {
            max_y = std::max(max_y, static_cast<std::uint32_t>(w.screen_y) + w.height + 48U);
        }
    }
    HostFramebuffer fb{};
    fb.width = std::clamp(max_x, 640U, state.display_width);
    fb.height = std::clamp(max_y, 480U, state.display_height);
    fb.stride = fb.width * 4U;
    fb.title = "macOS 27 SkyLight Desktop";
    fb.rgba.assign(static_cast<std::size_t>(fb.stride) * fb.height, 255U);

    // Subtle macOS desktop backdrop + 24px top menu bar.
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 0,
                      static_cast<std::int32_t>(fb.width), static_cast<std::int32_t>(fb.height),
                      0, 214U, 220U, 229U, 255U);
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 0,
                      static_cast<std::int32_t>(fb.width), 24, 0, 243U, 244U, 246U, 255U);
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 24,
                      static_cast<std::int32_t>(fb.width), 1, 0, 198U, 202U, 210U, 255U);
    fill_circle(fb.rgba, fb.width, fb.height, 16, 12, 5, 52U, 56U, 64U);

    const std::uint32_t top_wid = state.key_wid();
    for (const std::uint32_t wid : state.z_order) {
        const auto it = state.windows.find(wid);
        if (it == state.windows.end() || !WindowServerState::is_user_window(it->second)) continue;
        draw_window_into_framebuffer(fb, it->second, it->second.screen_x, it->second.screen_y, wid == top_wid, true);
    }
    state.on_present(std::move(fb));
}

struct CaParseContext {
    std::span<const std::byte> stream;
    MachContext& ctx;
    const HostMachRequest& req;
    std::span<const std::uint32_t> attached_ports;
    std::size_t mem_port_cursor{};
    std::size_t iosurf_port_cursor{};
    WindowRecord& win;

    [[nodiscard]] bool skip_texture_tail(std::size_t& p, std::uint32_t obj_flags, CaDecodedImage* out_img = nullptr) {
        if (p >= stream.size()) return false;
        const std::uint8_t cs_tag = std::to_integer<std::uint8_t>(stream[p++]);
        if (cs_tag == 0U || cs_tag == 3U) {
            // null or cached colorspace: 0 extra bytes
        } else if (cs_tag == 1U) {
            if (p >= stream.size()) return false;
            ++p; // built-in colorspace index
        } else if (cs_tag == 4U) {
            // Named CGColorSpace: encode_cfobject(CFString) -> [u8 cf_type][encode_object(CA::Render::String)]
            if (p >= stream.size()) return false;
            ++p; // cf_type
            std::string cs_name;
            if (!parse_string_object(p, cs_name)) return false;
        } else {
            return false;
        }
        // u32 [+0x20] + 4 * u16 [+0x18..+0x1f] = 12 bytes, then shape tag (4 bytes)
        if (p + 16U > stream.size()) return false;
        p += 12U;
        const std::uint32_t shape_tag = read_u32(stream, p);
        p += 4U;
        if (shape_tag == 0U || shape_tag == 0xffffffffU) {
            // none or infinite
        } else if (shape_tag == 0xfffffffeU) {
            if (p + 16U > stream.size()) return false;
            p += 16U; // CA::Bounds (4 x int32)
        } else if (shape_tag <= 4096U && p + shape_tag <= stream.size()) {
            p += shape_tag;
        } else {
            return false;
        }
        // u32 [+0x40] + u32 [+0x44] + u8 [+0x74] + u8 [+0x75] = 10 bytes
        if (p + 10U > stream.size()) return false;
        p += 10U;
        if ((obj_flags & 0x1000U) != 0U) {
            if (p + 20U > stream.size()) return false;
            if (out_img != nullptr) {
                const float r = read_f32(stream, p + 0U);
                const float g = read_f32(stream, p + 4U);
                const float b = read_f32(stream, p + 8U);
                const float a = read_f32(stream, p + 12U);
                if (std::isfinite(r) && std::isfinite(g) && std::isfinite(b) && std::isfinite(a)) {
                    out_img->has_tint = true;
                    out_img->tint_r = r;
                    out_img->tint_g = g;
                    out_img->tint_b = b;
                    out_img->tint_a = a;
                }
            }
            p += 20U;
        }
        return true;
    }

    [[nodiscard]] bool parse_image_object(std::size_t& cursor, CaDecodedImage& out_img, bool& cursor_exact) {
        cursor_exact = false;
        std::size_t i = cursor;
        if (i + 32U > stream.size() || stream[i] != std::byte{0x17}) return false;
        const std::uint32_t obj_flags = read_u32(stream, i + 1U);
        const std::uint8_t fmt = std::to_integer<std::uint8_t>(stream[i + 5U]);
        const std::uint8_t mip = std::to_integer<std::uint8_t>(stream[i + 6U]);
        const std::uint32_t iw = read_u32(stream, i + 7U);
        const std::uint32_t ih = read_u32(stream, i + 11U);
        if (mip < 1U || mip > 8U || iw < 1U || iw > 4096U || ih < 1U || ih > 4096U || fmt >= 38U) {
            return false;
        }
        if (i + 15U + 8U * mip + 1U > stream.size()) return false;
        const std::uint64_t rb = read_u64(stream, i + 15U);
        const std::size_t bpp = ca_image_bpp(fmt);
        if (rb < static_cast<std::uint64_t>(iw) * bpp || rb > static_cast<std::uint64_t>(iw) * 32U) return false;
        const std::size_t full_need = static_cast<std::size_t>(rb) * ih;
        const std::size_t min_need =
            (ih > 1U ? static_cast<std::size_t>(rb) * (ih - 1U) : 0U) + static_cast<std::size_t>(iw) * bpp;
        if (full_need == 0U || full_need > 16U * 1024U * 1024U) return false;

        std::size_t p = i + 15U + 8U * mip;
        const std::uint8_t has_shmem = std::to_integer<std::uint8_t>(stream[p++]);
        std::vector<std::byte> px_data;

        if (has_shmem == 1U) {
            if (p >= stream.size()) return false;
            const std::uint8_t tag = std::to_integer<std::uint8_t>(stream[p]);
            std::uint64_t sh_cache_key = 0ULL;
            if (tag == 0xffU) {
                if (p + 13U > stream.size()) return false;
                sh_cache_key = make_ca_cache_key(read_u64(stream, p + 1U), read_u32(stream, p + 9U));
                p += 13U;
                if (const auto cit = win.cached_images.find(sh_cache_key); cit != win.cached_images.end()) {
                    px_data = cit->second.pixels;
                }
            } else {
                if (tag == 0xfeU) {
                    if (p + 13U > stream.size()) return false;
                    sh_cache_key = make_ca_cache_key(read_u64(stream, p + 1U), read_u32(stream, p + 9U));
                    p += 13U;
                }
                if (p + 13U > stream.size() || stream[p] != std::byte{0x35}) return false;
                const std::uint32_t sh_flags = read_u32(stream, p + 1U);
                const std::uint64_t sh_size = read_u64(stream, p + 5U);
                if ((sh_flags & 3U) != 0U) {
                    if (p + 21U > stream.size()) return false;
                    const std::uint64_t sh_offset = read_u64(stream, p + 13U);
                    p += 21U;
                    while (mem_port_cursor < attached_ports.size() &&
                           !ctx.guest_memory_entry(attached_ports[mem_port_cursor])) {
                        ++mem_port_cursor;
                    }
                    if (mem_port_cursor < attached_ports.size() && req.address_space != nullptr) {
                        const auto mem_port = attached_ports[mem_port_cursor++];
                        if (const auto entry = ctx.guest_memory_entry(mem_port)) {
                            const std::size_t sh_header =
                                (sh_size > full_need && sh_size - full_need <= 4096U)
                                    ? static_cast<std::size_t>(sh_size - full_need)
                                    : 0U;
                            std::size_t off_in_entry = static_cast<std::size_t>(sh_offset) + sh_header;
                            if (off_in_entry + min_need > entry->size) {
                                off_in_entry = sh_header;
                            }
                            if (entry->size >= off_in_entry + min_need) {
                                const std::size_t to_read = std::min<std::size_t>(full_need, entry->size - off_in_entry);
                                px_data.assign(full_need, std::byte{0});
                                if (!req.address_space->read(
                                        entry->address + off_in_entry,
                                        std::span<std::byte>{px_data.data(), to_read})) {
                                    px_data.clear();
                                }
                            }
                        }
                    }
                } else {
                    if (sh_size < min_need || sh_size > stream.size() - (p + 13U)) return false;
                    const std::size_t copy_n = std::min<std::size_t>(full_need, static_cast<std::size_t>(sh_size));
                    px_data.assign(full_need, std::byte{0});
                    std::copy_n(stream.data() + p + 13U, copy_n, px_data.data());
                    p += 13U + static_cast<std::size_t>(sh_size);
                }
                if (sh_cache_key != 0ULL && !px_data.empty()) {
                    CaDecodedImage cached{};
                    cached.width = iw;
                    cached.height = ih;
                    cached.format = fmt;
                    cached.rowbytes = static_cast<std::uint32_t>(rb);
                    cached.obj_flags = obj_flags;
                    cached.pixels = px_data;
                    win.cached_images[sh_cache_key] = std::move(cached);
                }
            }
        } else if (has_shmem == 0U) {
            if (p + 8U > stream.size()) return false;
            const std::uint64_t dlen = read_u64(stream, p);
            p += 8U;
            if (dlen < min_need || dlen > stream.size() - p) return false;
            const std::size_t copy_n = std::min<std::size_t>(full_need, static_cast<std::size_t>(dlen));
            px_data.assign(full_need, std::byte{0});
            std::copy_n(stream.data() + p, copy_n, px_data.data());
            p += static_cast<std::size_t>(dlen);
        } else {
            return false;
        }

        out_img.width = iw;
        out_img.height = ih;
        out_img.format = fmt;
        out_img.rowbytes = static_cast<std::uint32_t>(rb);
        out_img.obj_flags = obj_flags;
        out_img.pixels = std::move(px_data);

        if (skip_texture_tail(p, obj_flags, &out_img)) {
            cursor = p;
            cursor_exact = true;
        } else {
            cursor = p;
            cursor_exact = false;
        }
        return !out_img.pixels.empty();
    }

    [[nodiscard]] bool parse_surface_object(std::size_t& cursor, std::uint32_t& out_surface_id, bool& cursor_exact) {
        // CA::Render::Surface::encode (macOS 27 QuartzCore):
        //   0x3a | u8 has_backing
        //   if has_backing == 0:
        //     u32 obj_flags | u32 [+0x90] | u8 port_tag (0=none, 1/3=IOSurface Mach port, 2=24B inline)
        //   if has_backing == 1:
        //     u32 obj_flags | encode_object([+0x78] Shmem/Object)
        //     if (obj_flags & (1<<21)): u8 has_port (1=IOSurface Mach port, 0=none)
        //   followed by 7 u8 flags ([+0x1b0] bit4, bit5, [+0x1a0], vtbl+0x138/0x140/0x148/0x130)
        //   + CA::Render::Texture::encode.
        cursor_exact = false;
        out_surface_id = 0U;
        std::size_t p = cursor;
        if (p + 7U > stream.size() || stream[p] != std::byte{0x3a}) return false;
        ++p;
        const auto consume_iosurface_port = [&]() {
            while (iosurf_port_cursor < attached_ports.size() &&
                   !ctx.guest_iosurface_for_port(attached_ports[iosurf_port_cursor])) {
                ++iosurf_port_cursor;
            }
            if (iosurf_port_cursor < attached_ports.size()) {
                if (const auto surf = ctx.guest_iosurface_for_port(attached_ports[iosurf_port_cursor++])) {
                    out_surface_id = surf->surface_id;
                }
            }
        };
        const std::uint8_t has_backing = std::to_integer<std::uint8_t>(stream[p++]);
        std::uint32_t obj_flags = 0U;
        if (has_backing == 0U) {
            if (p + 9U > stream.size()) return false;
            obj_flags = read_u32(stream, p);
            p += 8U; // obj_flags + u32 [+0x90]
            const std::uint8_t port_tag = std::to_integer<std::uint8_t>(stream[p++]);
            if (port_tag == 1U || port_tag == 3U) {
                consume_iosurface_port();
            } else if (port_tag == 2U) {
                if (p + 24U > stream.size()) return false;
                p += 24U;
            }
        } else if (has_backing == 1U) {
            if (p + 5U > stream.size()) return false;
            obj_flags = read_u32(stream, p);
            p += 4U;
            const std::uint8_t btag = std::to_integer<std::uint8_t>(stream[p]);
            if (btag == 0x00U) {
                ++p;
            } else if (btag == 0xffU) {
                if (p + 13U > stream.size()) return false;
                p += 13U;
            } else {
                if (btag == 0xfeU) {
                    if (p + 13U >= stream.size()) return false;
                    p += 13U;
                }
                if (p + 13U <= stream.size() && stream[p] == std::byte{0x35}) {
                    p += 13U;
                } else {
                    return false;
                }
            }
            if ((obj_flags & (1U << 21U)) != 0U) {
                if (p >= stream.size()) return false;
                const std::uint8_t has_port = std::to_integer<std::uint8_t>(stream[p++]);
                if (has_port == 1U) consume_iosurface_port();
            }
        } else {
            return false;
        }
        // 7 trailing u8 Surface flags + Texture::encode
        if (p + 7U > stream.size()) return false;
        p += 7U;
        if (skip_texture_tail(p, obj_flags)) {
            cursor = p;
            cursor_exact = true;
        } else {
            cursor = p;
        }
        return true;
    }

    [[nodiscard]] bool parse_string_object(std::size_t& cursor, std::string& out_str) {
        if (cursor >= stream.size()) return false;
        const std::uint8_t tag = std::to_integer<std::uint8_t>(stream[cursor]);
        if (tag == 0x00U) {
            ++cursor;
            return true;
        }
        if (tag == 0xffU) {
            if (cursor + 13U > stream.size()) return false;
            const std::uint64_t key = make_ca_cache_key(read_u64(stream, cursor + 1U), read_u32(stream, cursor + 9U));
            cursor += 13U;
            if (const auto it = win.cached_strings.find(key); it != win.cached_strings.end()) {
                out_str = it->second;
            }
            return true;
        }
        std::uint64_t def_key = 0ULL;
        std::size_t p = cursor;
        if (tag == 0xfeU) {
            if (p + 13U > stream.size()) return false;
            def_key = make_ca_cache_key(read_u64(stream, p + 1U), read_u32(stream, p + 9U));
            p += 13U;
        }
        if (p + 5U > stream.size() || stream[p] != std::byte{0x37}) return false;
        const std::uint32_t slen = read_u32(stream, p + 1U);
        if (slen > 256U || p + 5U + slen > stream.size()) return false;
        out_str.assign(reinterpret_cast<const char*>(stream.data() + p + 5U), slen);
        cursor = p + 5U + slen;
        if (def_key != 0ULL) win.cached_strings[def_key] = out_str;
        return true;
    }

    [[nodiscard]] bool skip_simple_ext_object(std::size_t& p, std::vector<double>* out_vec = nullptr, int depth = 0) {
        if (depth > 8 || p >= stream.size()) return false;
        const std::uint8_t tag = std::to_integer<std::uint8_t>(stream[p]);
        if (tag == 0x00U) {
            ++p;
            return true;
        }
        if (tag == 0xffU) {
            if (p + 13U > stream.size()) return false;
            p += 13U;
            return true;
        }
        if (tag == 0xfeU) {
            if (p + 13U > stream.size()) return false;
            p += 13U;
            return skip_simple_ext_object(p, out_vec, depth + 1);
        }
        if (tag == 0x3fU) { // CA::Render::Vector: u32 count + count * f64
            if (p + 5U > stream.size()) return false;
            const std::uint32_t cnt = read_u32(stream, p + 1U);
            if (cnt > 64U || p + 5U + static_cast<std::size_t>(cnt) * 8U > stream.size()) return false;
            if (out_vec != nullptr) {
                out_vec->resize(cnt);
                for (std::uint32_t k = 0U; k < cnt; ++k) {
                    (*out_vec)[k] = read_f64(stream, p + 5U + static_cast<std::size_t>(k) * 8U);
                }
            }
            p += 5U + static_cast<std::size_t>(cnt) * 8U;
            return true;
        }
        if (tag == 0x37U) { // CA::Render::String
            std::string dummy;
            return parse_string_object(p, dummy);
        }
        return false;
    }

    [[nodiscard]] bool try_parse_layer_ext(std::size_t& cursor, CaLayerNode& node) {
        if (cursor >= stream.size()) return false;
        const std::uint8_t has_ext = std::to_integer<std::uint8_t>(stream[cursor++]);
        if (has_ext == 0U) return true;
        if (has_ext != 1U) return false;

        // Layer::Ext begins with 21 encode_object() slots (0x00..0xa8, skipping 0x90).
        // Slot 2 (+0x10) is transform (Vector[16] double 4x4 matrix).
        std::size_t p = cursor;
        for (int slot = 0; slot < 21; ++slot) {
            std::vector<double> vec;
            if (!skip_simple_ext_object(p, (slot == 2 || slot == 6) ? &vec : nullptr)) {
                return false; // Complex subclass/filter/animation ext; keep POD values safely.
            }
            if (slot == 2 && vec.size() == 16U) {
                if (std::isfinite(vec[0]) && std::abs(vec[0]) > 1e-4 && std::abs(vec[0]) <= 16.0) node.sx = vec[0];
                if (std::isfinite(vec[5]) && std::abs(vec[5]) > 1e-4 && std::abs(vec[5]) <= 16.0) node.sy = vec[5];
                if (std::isfinite(vec[12]) && std::abs(vec[12]) <= 4096.0) node.tx = vec[12];
                if (std::isfinite(vec[13]) && std::abs(vec[13]) <= 4096.0) node.ty = vec[13];
            } else if (slot == 6 && vec.size() == 4U) {
                if (std::isfinite(vec[0]) && std::isfinite(vec[1]) &&
                    std::isfinite(vec[2]) && std::isfinite(vec[3]) &&
                    vec[0] >= 0.0 && vec[1] >= 0.0 && vec[2] > 0.0 && vec[3] > 0.0 &&
                    vec[0] + vec[2] <= 1.001 && vec[1] + vec[3] <= 1.001) {
                    node.cc_x = static_cast<float>(vec[0]);
                    node.cc_y = static_cast<float>(vec[1]);
                    node.cc_w = static_cast<float>(vec[2]);
                    node.cc_h = static_cast<float>(vec[3]);
                }
            }
        }
        // Fixed POD layout of Layer::Ext right after the 21 object slots:
        //   +0x00 (16B): Ext+0xb0 (4 floats contentsCenter: x, y, w, h)
        //   +0x10 (16B): Ext+0xc0 (double anchorPoint.x, anchorPoint.y)
        //   +0x20 (16B): Ext+0xd0 (anchorPointZ, zPosition)
        //   +0x30 (20B): Ext+0xe0
        //   +0x44 ( 8B): Ext+0xf4
        //   +0x4c ( 4B): Ext+0xfc
        //   +0x50 ( 4B): Ext+0x100 (float cornerRadius; 0x7fe00000 NaN = pill min(w,h)*0.5)
        //   +0x54 ( 4B): Ext+0x104 (float borderOffset)
        //   +0x58 ( 4B): Ext+0x108 (float borderWidth)
        //   +0x5c (20B): Ext+0x10c..0x11c (5 floats borderColor R,G,B,A,headroom)
        //   +0x70 (20B): Ext+0x120..0x130 (5 u32s)
        //   +0x84 (20B): Ext+0x134..0x144 (5 floats contentsMultiplyColor R,G,B,A,headroom)
        if (p + 0x70U + 92U > stream.size()) return false;
        const float cx = read_f32(stream, p + 0x00U);
        const float cy = read_f32(stream, p + 0x04U);
        const float cw = read_f32(stream, p + 0x08U);
        const float ch = read_f32(stream, p + 0x0cU);
        if (std::isfinite(cx) && std::isfinite(cy) && std::isfinite(cw) && std::isfinite(ch) &&
            cx >= 0.0f && cy >= 0.0f && cw > 0.0f && ch > 0.0f && cx + cw <= 1.001f && cy + ch <= 1.001f) {
            node.cc_x = cx;
            node.cc_y = cy;
            node.cc_w = cw;
            node.cc_h = ch;
        }
        const float mr = read_f32(stream, p + 0x84U);
        const float mg = read_f32(stream, p + 0x88U);
        const float mb = read_f32(stream, p + 0x8cU);
        const float ma = read_f32(stream, p + 0x90U);
        if (std::isfinite(mr) && std::isfinite(mg) && std::isfinite(mb) && std::isfinite(ma) &&
            ma >= 0.0f && ma <= 1.5f) {
            node.mul_r = mr;
            node.mul_g = mg;
            node.mul_b = mb;
            node.mul_a = ma;
            node.has_mul_color = true;
        }
        const double ax = read_f64(stream, p + 0x10U);
        const double ay = read_f64(stream, p + 0x18U);
        if (std::isfinite(ax) && ax >= -2.0 && ax <= 3.0 &&
            std::isfinite(ay) && ay >= -2.0 && ay <= 3.0) {
            node.anchor_x = ax;
            node.anchor_y = ay;
        }
        const double zpos = read_f64(stream, p + 0x28U);
        if (std::isfinite(zpos) && zpos >= -1e9 && zpos <= 1e9) {
            node.z_position = zpos;
        }
        const std::uint32_t cr_bits = read_u32(stream, p + 0x50U);
        if (cr_bits == 0x7fe00000U) {
            node.corner_radius = static_cast<float>(std::min(node.bounds_w, node.bounds_h) * 0.5);
        } else {
            const float cr = std::bit_cast<float>(cr_bits);
            if (std::isfinite(cr) && cr >= 0.0f && cr <= 512.0f) {
                node.corner_radius = cr;
            }
        }
        const float bw = read_f32(stream, p + 0x58U);
        if (std::isfinite(bw) && bw >= 0.0f && bw <= 32.0f) {
            node.border_width = bw;
            node.border_r = read_f32(stream, p + 0x5cU);
            node.border_g = read_f32(stream, p + 0x60U);
            node.border_b = read_f32(stream, p + 0x64U);
            node.border_a = read_f32(stream, p + 0x68U);
        }
        p += 0x70U + 92U;
        // Trailing 2 object slots (+0x188, +0x190) + 1 byte (+0x1a0).
        if (!skip_simple_ext_object(p) || !skip_simple_ext_object(p) || p >= stream.size()) {
            cursor = p;
            return false;
        }
        ++p; // +0x1a0
        node.contents_swizzle_rgba = (std::to_integer<std::uint8_t>(stream[p - 1U]) & 1U) != 0U;
        cursor = p;
        return true;
    }
};

void composite_ca_commit(
    WindowServerState& state,
    MachContext& ctx,
    const HostMachRequest& req,
    std::span<const std::byte> stream) {
    if (!state.on_present || stream.size() < 64U) return;

    WindowRecord* target_win = state.find_window_for_ca_port(req.destination_port);
    if (target_win == nullptr) return;

    const auto attached_ports = extract_mach_port_descriptors(req.bytes);
    CaParseContext parser{stream, ctx, req, attached_ports, 0U, 0U, *target_win};
    const std::uint64_t seq = ++target_win->commit_seq;

    std::uint32_t win_w = target_win->width;
    std::uint32_t win_h = target_win->height;
    std::size_t tree_layers_parsed = 0U;

    // Structured scan of SET_OBJECT (0x02) + CA::Render::Layer (0x1e) records in stream order.
    for (std::size_t i = 0U; i + 93U <= stream.size(); ++i) {
        // Handle SET_OBJECT(layer_id, NULL) deletions cleanly.
        if (stream[i] == std::byte{0x02} && i + 18U <= stream.size() && stream[i + 13U] == std::byte{0x00}) {
            const std::uint64_t del_id = read_u64(stream, i + 1U);
            const std::uint32_t del_flags = read_u32(stream, i + 9U);
            if (del_flags <= 0xffU && target_win->layer_tree.contains(del_id)) {
                target_win->layer_tree.erase(del_id);
                i += 17U;
                continue;
            }
        }

        if (stream[i] != std::byte{0x1e}) continue;
        const std::uint32_t obj_flags = read_u32(stream, i + 1U);
        if (obj_flags > 0x00ffffffU) continue;
        const double px = read_f64(stream, i + 45U);
        const double py = read_f64(stream, i + 53U);
        const double bx = read_f64(stream, i + 61U);
        const double by = read_f64(stream, i + 69U);
        const double bw = read_f64(stream, i + 77U);
        const double bh = read_f64(stream, i + 85U);
        if (!std::isfinite(px) || !std::isfinite(py) ||
            !std::isfinite(bx) || !std::isfinite(by) ||
            !std::isfinite(bw) || !std::isfinite(bh) ||
            bw < 0.0 || bw > 4096.0 || bh < 0.0 || bh > 4096.0 ||
            px < -4096.0 || px > 8192.0 || py < -4096.0 || py > 8192.0 ||
            bx < -8192.0 || bx > 8192.0 || by < -8192.0 || by > 8192.0) {
            continue;
        }

        // Check for preceding SET_OBJECT(0x02, u64 layer_id, u32 set_flags) header at i - 13.
        std::uint64_t layer_id = 0ULL;
        if (i >= 13U && stream[i - 13U] == std::byte{0x02}) {
            layer_id = read_u64(stream, i - 12U);
        }

        CaLayerNode node{};
        node.layer_id = layer_id;
        node.last_commit_seq = seq;
        node.pos_x = px;
        node.pos_y = py;
        node.bounds_x = bx;
        node.bounds_y = by;
        node.bounds_w = bw;
        node.bounds_h = bh;

        // Exact Layer[0x10..0x37] POD fields (verified against CA::Render::Layer::show):
        const std::uint8_t opacity_u8 = std::to_integer<std::uint8_t>(stream[i + 25U]);
        node.opacity = static_cast<float>(opacity_u8) / 255.0f;
        const std::uint64_t lflags = read_u64(stream, i + 29U);
        node.masks_to_bounds = (lflags & (1ULL << 40U)) != 0ULL;
        node.hidden = (lflags & (1ULL << 43U)) != 0ULL;
        node.geometry_flipped = (lflags & (1ULL << 44U)) != 0ULL;
        const std::uint8_t flags2_b2 = std::to_integer<std::uint8_t>(stream[i + 39U]); // Layer+0x32
        const std::uint8_t flags2_b3 = std::to_integer<std::uint8_t>(stream[i + 40U]); // Layer+0x33
        node.has_bg_color = (flags2_b2 & 0x20U) != 0U;
        if (node.has_bg_color) {
            node.bg_r = read_f32(stream, i + 5U);
            node.bg_g = read_f32(stream, i + 9U);
            node.bg_b = read_f32(stream, i + 13U);
            node.bg_a = read_f32(stream, i + 17U);
        }
        const bool anchor_zero = (flags2_b3 & 0x04U) != 0U;
        node.anchor_x = anchor_zero ? 0.0 : 0.5;
        node.anchor_y = anchor_zero ? 0.0 : 0.5;

        // Parse Layer+0x68 (contents) immediately after the 88-byte POD at i + 93.
        std::size_t cursor = i + 93U;
        bool cursor_ok = true;
        if (cursor < stream.size()) {
            const std::uint8_t ctag = std::to_integer<std::uint8_t>(stream[cursor]);
            if (ctag == 0x00U) {
                ++cursor;
            } else if (ctag == 0xffU) {
                if (cursor + 13U <= stream.size()) {
                    node.contents_cache_key = make_ca_cache_key(read_u64(stream, cursor + 1U), read_u32(stream, cursor + 9U));
                    cursor += 13U;
                } else {
                    cursor_ok = false;
                }
            } else if (ctag == 0xfeU) {
                if (cursor + 13U < stream.size()) {
                    const std::uint64_t ckey = make_ca_cache_key(read_u64(stream, cursor + 1U), read_u32(stream, cursor + 9U));
                    cursor += 13U;
                    node.contents_cache_key = ckey;
                    const std::uint8_t inner = std::to_integer<std::uint8_t>(stream[cursor]);
                    if (inner == 0x17U) {
                        CaDecodedImage img{};
                        bool exact = false;
                        if (parser.parse_image_object(cursor, img, exact)) {
                            target_win->cached_images[ckey] = std::move(img);
                        }
                        cursor_ok = exact;
                    } else if (inner == 0x3aU) {
                        std::uint32_t sid = 0U;
                        bool exact = false;
                        if (parser.parse_surface_object(cursor, sid, exact) && sid != 0U) {
                            node.surface_id = sid;
                            target_win->cached_surfaces[ckey] = sid;
                        }
                        cursor_ok = exact;
                    } else {
                        cursor_ok = false;
                    }
                } else {
                    cursor_ok = false;
                }
            } else if (ctag == 0x17U) {
                CaDecodedImage img{};
                bool exact = false;
                if (parser.parse_image_object(cursor, img, exact)) {
                    node.has_inline_image = true;
                    node.inline_image = std::move(img);
                }
                cursor_ok = exact;
            } else if (ctag == 0x3aU) {
                std::uint32_t sid = 0U;
                bool exact = false;
                if (parser.parse_surface_object(cursor, sid, exact) && sid != 0U) {
                    node.surface_id = sid;
                }
                cursor_ok = exact;
            } else {
                cursor_ok = false;
            }
        }

        // Parse Layer+0x70 (sublayers), Layer+0x78 (u64), Layer+0x80 (name), Layer+0x88 (Ext).
        if (cursor_ok && cursor < stream.size()) {
            const std::uint8_t stag = std::to_integer<std::uint8_t>(stream[cursor]);
            if (stag == 0x00U) {
                ++cursor;
            } else if (stag == 0x01U && cursor + 9U <= stream.size()) {
                const std::uint32_t arr_flags = read_u32(stream, cursor + 1U);
                const std::uint32_t count = read_u32(stream, cursor + 5U);
                if ((arr_flags & 1U) != 0U && count <= 1024U &&
                    cursor + 9U + static_cast<std::size_t>(count) * 8U <= stream.size()) {
                    node.sublayer_ids.reserve(count);
                    for (std::uint32_t k = 0U; k < count; ++k) {
                        node.sublayer_ids.push_back(read_u64(stream, cursor + 9U + static_cast<std::size_t>(k) * 8U));
                    }
                    cursor += 9U + static_cast<std::size_t>(count) * 8U;
                } else {
                    cursor_ok = false;
                }
            } else {
                cursor_ok = false;
            }
        }

        bool has_changed_mask = false;
        std::uint32_t changed_mask = 0xffffffffU;
        if (cursor_ok && cursor + 8U <= stream.size()) {
            cursor += 8U; // Layer+0x78
            if (parser.parse_string_object(cursor, node.name)) {
                if (parser.try_parse_layer_ext(cursor, node) && cursor + 4U <= stream.size()) {
                    changed_mask = read_u32(stream, cursor);
                    cursor += 4U;
                    has_changed_mask = true;
                }
            }
        }

        if (layer_id != 0ULL) {
            // Apply CA::Render::Layer::copy_properties delta merge semantics against previous layer state!
            if (const auto prev = target_win->layer_tree.find(layer_id); prev != target_win->layer_tree.end()) {
                const CaLayerNode& old = prev->second;
                if (has_changed_mask) {
                    if ((changed_mask & 0x0001U) == 0U) {
                        node.has_inline_image = old.has_inline_image;
                        node.inline_image = old.inline_image;
                        node.contents_cache_key = old.contents_cache_key;
                        node.surface_id = old.surface_id;
                    }
                    if ((changed_mask & 0x0002U) == 0U) {
                        node.sublayer_ids = old.sublayer_ids;
                    }
                    if ((changed_mask & 0x0008U) == 0U) {
                        node.opacity = old.opacity;
                        node.hidden = old.hidden;
                        node.pos_x = old.pos_x;
                        node.pos_y = old.pos_y;
                    }
                    if ((changed_mask & 0x0010U) == 0U) {
                        node.bounds_x = old.bounds_x;
                        node.bounds_y = old.bounds_y;
                        node.bounds_w = old.bounds_w;
                        node.bounds_h = old.bounds_h;
                        node.masks_to_bounds = old.masks_to_bounds;
                        node.geometry_flipped = old.geometry_flipped;
                        node.anchor_x = old.anchor_x;
                        node.anchor_y = old.anchor_y;
                        node.z_position = old.z_position;
                        node.has_bg_color = old.has_bg_color;
                        node.bg_r = old.bg_r;
                        node.bg_g = old.bg_g;
                        node.bg_b = old.bg_b;
                        node.bg_a = old.bg_a;
                        node.corner_radius = old.corner_radius;
                        node.border_width = old.border_width;
                        node.border_r = old.border_r;
                        node.border_g = old.border_g;
                        node.border_b = old.border_b;
                        node.border_a = old.border_a;
                        node.tx = old.tx;
                        node.ty = old.ty;
                        node.sx = old.sx;
                        node.sy = old.sy;
                    }
                    if ((changed_mask & 0x8000U) == 0U) {
                        node.name = old.name;
                    }
                } else if (!cursor_ok) {
                    if (node.sublayer_ids.empty()) node.sublayer_ids = old.sublayer_ids;
                    if (node.name.empty()) node.name = old.name;
                }
            }
            if (node.bounds_w >= 200.0 && node.bounds_h >= 120.0 &&
                (node.name == "NSThemeFrame" || node.name.find("Window") != std::string::npos)) {
                win_w = static_cast<std::uint32_t>(std::lround(node.bounds_w));
                win_h = static_cast<std::uint32_t>(std::lround(node.bounds_h));
            }
            target_win->layer_tree[layer_id] = std::move(node);
            ++tree_layers_parsed;
        } else if (bw >= 200.0 && bh >= 120.0 &&
                   (node.name.empty() || node.name.find("Window") != std::string::npos || node.name == "NSThemeFrame")) {
            win_w = static_cast<std::uint32_t>(std::lround(bw));
            win_h = static_cast<std::uint32_t>(std::lround(bh));
        }

        if (cursor > i + 1U) {
            i = cursor - 1U;
        }
    }

    // Fallback for flat synthetic CA::Render streams without SET_OBJECT (0x02) tree IDs.
    if (tree_layers_parsed == 0U && target_win->layer_tree.empty()) {
        std::size_t flat_port_cursor = 0U;
        for (std::size_t i = 0U; i + 93U <= stream.size(); ++i) {
            if (stream[i] != std::byte{0x1e}) continue;
            const std::uint32_t obj_flags = read_u32(stream, i + 1U);
            if (obj_flags > 0xffU) continue;
            const double px = read_f64(stream, i + 45U);
            const double py = read_f64(stream, i + 53U);
            const double bw = read_f64(stream, i + 77U);
            const double bh = read_f64(stream, i + 85U);
            if (!std::isfinite(px) || !std::isfinite(py) || !std::isfinite(bw) || !std::isfinite(bh) ||
                bw < 8.0 || bw > 2048.0 || bh < 8.0 || bh > 2048.0 ||
                px < -64.0 || px > 2048.0 || py < -64.0 || py > 2048.0) {
                continue;
            }
            ParsedCaLayer layer{px, py, bw, bh, {}};
            const std::size_t scan_end = std::min<std::size_t>(stream.size(), i + 320U);
            for (std::size_t k = i + 93U; k + 8U < scan_end; ++k) {
                if (stream[k] == std::byte{0x37}) {
                    const std::uint32_t slen = read_u32(stream, k + 1U);
                    if (slen >= 4U && slen <= 64U && k + 5U + slen <= stream.size()) {
                        bool ascii = true;
                        for (std::size_t c = 0U; c < slen; ++c) {
                            const auto ch = std::to_integer<unsigned char>(stream[k + 5U + c]);
                            if (ch < 0x20U || ch > 0x7eU) { ascii = false; break; }
                        }
                        if (ascii) {
                            layer.label.assign(reinterpret_cast<const char*>(stream.data() + k + 5U), slen);
                            break;
                        }
                    }
                }
            }
            bool updated = false;
            for (auto& existing : target_win->retained_layers) {
                if (std::lround(existing.pos_x) == std::lround(px) &&
                    std::lround(existing.pos_y) == std::lround(py) &&
                    std::lround(existing.width) == std::lround(bw) &&
                    std::lround(existing.height) == std::lround(bh)) {
                    if (!layer.label.empty()) existing.label = layer.label;
                    updated = true;
                    break;
                }
            }
            if (!updated) target_win->retained_layers.push_back(std::move(layer));
        }
        for (std::size_t i = 0U; i + 32U <= stream.size(); ++i) {
            if (stream[i] != std::byte{0x17}) continue;
            const std::uint8_t fmt = std::to_integer<std::uint8_t>(stream[i + 5U]);
            const std::uint8_t mip = std::to_integer<std::uint8_t>(stream[i + 6U]);
            const std::uint32_t iw = read_u32(stream, i + 7U);
            const std::uint32_t ih = read_u32(stream, i + 11U);
            if (mip < 1U || mip > 4U || iw < 1U || iw > 2048U || ih < 1U || ih > 2048U || fmt >= 38U) continue;
            const std::uint64_t rb = read_u64(stream, i + 15U);
            const std::size_t after_rb = i + 15U + 8U * mip;
            if (rb < iw || rb > static_cast<std::uint64_t>(iw) * 16U || after_rb + 16U > stream.size() ||
                stream[after_rb] != std::byte{1}) {
                continue;
            }
            std::size_t sh_off = after_rb + 1U;
            if (stream[sh_off] == std::byte{0xfe} && sh_off + 14U < stream.size()) sh_off += 13U;
            if (sh_off + 13U > stream.size() || stream[sh_off] != std::byte{0x35}) continue;
            const std::uint32_t sh_flags = read_u32(stream, sh_off + 1U);
            const std::uint64_t sh_size = read_u64(stream, sh_off + 5U);
            const std::size_t need = static_cast<std::size_t>(rb) * ih;
            std::vector<std::byte> px_data;
            if ((sh_flags & 3U) != 0U) {
                while (flat_port_cursor < attached_ports.size() &&
                       !ctx.guest_memory_entry(attached_ports[flat_port_cursor])) {
                    ++flat_port_cursor;
                }
                if (flat_port_cursor < attached_ports.size() && req.address_space != nullptr) {
                    const auto mem_port = attached_ports[flat_port_cursor++];
                    if (const auto entry = ctx.guest_memory_entry(mem_port)) {
                        const std::size_t sh_header =
                            (sh_size > need && sh_size - need <= 4096U)
                                ? static_cast<std::size_t>(sh_size - need)
                                : 0U;
                        if (entry->size >= sh_header + need && need <= 16U * 1024U * 1024U) {
                            px_data.resize(need);
                            if (!req.address_space->read(entry->address + sh_header, px_data)) px_data.clear();
                        }
                    }
                }
            } else if (sh_size >= need && sh_size <= stream.size() - (sh_off + 13U)) {
                px_data.assign(
                    stream.begin() + static_cast<std::ptrdiff_t>(sh_off + 13U),
                    stream.begin() + static_cast<std::ptrdiff_t>(sh_off + 13U + need));
            }
            if (px_data.empty()) continue;
            ParsedCaImage img{};
            img.width = iw;
            img.height = ih;
            img.format = fmt;
            img.rowbytes = static_cast<std::uint32_t>(rb);
            img.dst_x = -1;
            img.dst_y = -1;
            for (const auto& rl : target_win->retained_layers) {
                if (!rl.label.empty() &&
                    static_cast<std::uint32_t>(std::lround(rl.width)) == iw &&
                    static_cast<std::uint32_t>(std::lround(rl.height)) == ih) {
                    img.dst_x = static_cast<std::int32_t>(std::lround(rl.pos_x));
                    img.dst_y = static_cast<std::int32_t>(win_h) -
                        static_cast<std::int32_t>(std::lround(rl.pos_y + rl.height));
                    break;
                }
            }
            img.pixels = std::move(px_data);
            bool replaced = false;
            for (auto& existing : target_win->retained_images) {
                if (existing.dst_x == img.dst_x && existing.dst_y == img.dst_y &&
                    existing.width == img.width && existing.height == img.height) {
                    existing.format = img.format;
                    existing.rowbytes = img.rowbytes;
                    existing.pixels = std::move(img.pixels);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) target_win->retained_images.push_back(std::move(img));
        }
    }

    // Adopt window size from the root layer (or the NSThemeFrame child inside 0x0 wrapper roots).
    if (const std::uint64_t root_id = find_ca_root_layer(*target_win); root_id != 0ULL) {
        std::uint64_t probe_id = root_id;
        for (int depth = 0; depth < 4; ++depth) {
            const auto it = target_win->layer_tree.find(probe_id);
            if (it == target_win->layer_tree.end()) break;
            const auto& n = it->second;
            if (n.bounds_w >= 120.0 && n.bounds_h >= 80.0 &&
                n.bounds_w <= 2048.0 && n.bounds_h <= 2048.0) {
                win_w = static_cast<std::uint32_t>(std::lround(n.bounds_w));
                win_h = static_cast<std::uint32_t>(std::lround(n.bounds_h));
                break;
            }
            if (n.sublayer_ids.empty()) break;
            // Pick the largest child subtree when descending through 0x0 wrapper layers.
            std::uint64_t best_child = 0ULL;
            std::size_t best_reach = 0U;
            for (std::uint64_t cid : n.sublayer_ids) {
                std::unordered_set<std::uint64_t> seen;
                const std::size_t r = count_ca_descendants(*target_win, cid, seen, 0);
                if (r > best_reach) {
                    best_reach = r;
                    best_child = cid;
                }
            }
            if (best_child == 0ULL) break;
            probe_id = best_child;
        }
    }

    target_win->width = win_w;
    target_win->height = win_h;
    target_win->has_commit = true;

    // Resolve zero-copy IOSurface layers & presented CAMetalLayer drawables.
    if (req.address_space != nullptr) {
        refresh_iosurface_images(*target_win, ctx, *req.address_space, attached_ports);
    }

    if (tree_layers_parsed == 0U && target_win->layer_tree.empty() &&
        target_win->retained_layers.empty() && target_win->retained_images.empty()) {
        return;
    }

    present_desktop_framebuffer(state);
}

// Parse macOS 27 SLSTransaction opcode 0x42 (SetWindowOrigin) records:
//   0x42 <tagged wid> <tagged screen_x> <tagged screen_y>
void parse_sls_transaction_origins(WindowServerState& state, std::span<const std::byte> msg) {
    if (msg.size() < 76U) return;
    const auto read_tagged_i32 = [&](std::size_t& pos, std::int32_t& out) -> bool {
        if (pos >= msg.size()) return false;
        const std::uint8_t tag = std::to_integer<std::uint8_t>(msg[pos++]);
        if (tag == 0x00U) { out = 0; return true; }
        if (tag == 0x10U && pos + 1U <= msg.size()) {
            out = static_cast<std::int32_t>(std::to_integer<std::uint8_t>(msg[pos++]));
            return true;
        }
        if (tag == 0x20U && pos + 2U <= msg.size()) {
            const std::uint16_t v =
                (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(msg[pos])) << 8U) |
                static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(msg[pos + 1U]));
            pos += 2U;
            out = static_cast<std::int32_t>(v);
            return true;
        }
        if (tag == 0x30U && pos + 4U <= msg.size()) {
            const std::uint32_t v =
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(msg[pos])) << 24U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(msg[pos + 1U])) << 16U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(msg[pos + 2U])) << 8U) |
                static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(msg[pos + 3U]));
            pos += 4U;
            out = static_cast<std::int32_t>(v);
            return true;
        }
        return false;
    };
    for (std::size_t k = 68U; k + 7U <= msg.size(); ++k) {
        if (msg[k] != std::byte{0x42}) continue;
        std::size_t p = k + 1U;
        std::int32_t wid_i = 0, sx = 0, sy = 0;
        if (!read_tagged_i32(p, wid_i) || wid_i < 100 || !state.windows.contains(static_cast<std::uint32_t>(wid_i))) {
            continue;
        }
        if (!read_tagged_i32(p, sx) || !read_tagged_i32(p, sy)) continue;
        if (sx >= 0 && sx < static_cast<std::int32_t>(state.display_width) &&
            sy >= 0 && sy < static_cast<std::int32_t>(state.display_height)) {
            auto& w = state.windows[static_cast<std::uint32_t>(wid_i)];
            w.screen_x = sx;
            w.screen_y = sy;
            w.has_origin = true;
            k = p - 1U;
        }
    }
}

} // namespace

std::uint32_t install_host_windowserver(
    MachContext& context,
    HostFramebufferCallback on_present,
    HostEventPollCallback on_poll_event) {
    install_host_bootstrap(context);
    if (const auto existing = context.lookup_host_service("com.apple.windowserver.active")) {
        return *existing;
    }

    auto state = std::make_shared<WindowServerState>();
    state->on_present = std::move(on_present);
    state->on_poll_event = std::move(on_poll_event);

    // Live CAMetalLayer multi-frame swapchain hook: whenever MTLCommandBuffer presentDrawable:
    // completes while an AppKit window is active, re-read the IOSurface and re-composite immediately!
    context.set_on_iosurface_presented(
        [state, ctx_ptr = &context](GuestAddressSpace& vm, std::uint32_t) {
            if (!state->on_present) return;
            bool any_layers = false;
            for (auto& [wid, win] : state->windows) {
                static_cast<void>(wid);
                if (!win.layer_tree.empty() || !win.retained_layers.empty()) {
                    any_layers = true;
                    refresh_iosurface_images(win, *ctx_ptr, vm, {});
                }
            }
            if (any_layers) present_desktop_framebuffer(*state);
        });

    auto ca_client_handler = [state](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
        if (req.message_id == kCaCommitOolMsgId && !req.out_of_line_memory.empty()) {
            composite_ca_commit(*state, ctx, req, req.out_of_line_memory[0].bytes);
            state->poll_and_queue_host_events(ctx);
        } else if (req.message_id == kCaCommitInlineMsgId && req.bytes.size() > 36U) {
            composite_ca_commit(*state, ctx, req, req.bytes.subspan(24U));
            state->poll_and_queue_host_events(ctx);
        }
        if (req.reply_port != 0U) {
            send_simple_reply(ctx, req.reply_port, req.message_id, 0U);
        }
        return kMachMsgSuccess;
    };

    auto ca_server_handler = [state, ca_client_handler](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
        if (req.message_id == kCaRegisterClientMsgId) {
            const auto ctx_id = state->next_ca_ctx_id++;
            const auto client_port = ctx.register_host_service({}, ca_client_handler);
            state->ca_port_to_ctx_id[client_port] = ctx_id;
            const auto shmem_port = ctx.register_host_memory_entry(
                std::vector<std::byte>(GuestAddressSpace::kPageSize * 4U, std::byte{0}));
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(84U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 84U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kCaRegisterClientMsgId + 100U);
                write_u32(reply, 24U, 2U);
                write_u32(reply, 28U, client_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                write_u32(reply, 40U, shmem_port);
                reply[50U] = std::byte{kMachMsgTypeMoveSend};
                reply[56U] = std::byte{1};
                write_u32(reply, 60U, ctx_id);
                write_u32(reply, 72U, 1U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kCaCreateFencePortMsgId) {
            const auto fence_id = state->next_fence_id++;
            const auto fence_port = ctx.register_host_service({}, ca_client_handler);
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(56U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 56U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kCaCreateFencePortMsgId + 100U);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, fence_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                reply[44U] = std::byte{1};
                write_u32(reply, 48U, static_cast<std::uint32_t>(fence_id & 0xffffffffU));
                write_u32(reply, 52U, static_cast<std::uint32_t>(fence_id >> 32U));
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kCaGetNeededAlignmentMsgId) {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(40U, std::byte{0});
                const std::uint32_t bits = static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U;
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 40U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kCaGetNeededAlignmentMsgId + 100U);
                reply[28U] = std::byte{1};
                write_u32(reply, 32U, 0U);
                write_u32(reply, 36U, 64U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kCaGetMaxIosurfaceSizeMsgId) {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(48U, std::byte{0});
                const std::uint32_t bits = static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U;
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 48U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kCaGetMaxIosurfaceSizeMsgId + 100U);
                reply[28U] = std::byte{1};
                write_u32(reply, 32U, 0U);
                write_u32(reply, 36U, 4096U);
                write_u32(reply, 40U, 4096U);
                write_u32(reply, 44U, 0U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        send_simple_reply(ctx, req.reply_port, req.message_id, kMigBadId);
        return kMachMsgSuccess;
    };
    state->ca_server_port = context.register_host_service("com.apple.CARenderServer", ca_server_handler);

    auto conn_handler = [state](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
        switch (req.message_id) {
        case kSlsSetGestureEventSubmaskMsgId:
        case kSlsSetWindowShapeMsgId:
            return kMachMsgSuccess;
        case kSlsSetWindowPropertyMsgId: {
            if (req.bytes.size() >= 80U && !req.out_of_line_memory.empty()) {
                const std::uint32_t wid = read_u32(req.bytes, 52U);
                const std::string_view key(reinterpret_cast<const char*>(req.bytes.data() + 64U), 15U);
                const auto& ob = req.out_of_line_memory[0].bytes;
                if (key == "kCGSWindowTitle" && ob.size() >= 10U &&
                    std::memcmp(ob.data(), "bplist00", 8U) == 0) {
                    const std::uint8_t tag = std::to_integer<std::uint8_t>(ob[8U]);
                    if ((tag & 0xf0U) == 0x50U) {
                        std::size_t slen = tag & 0x0fU;
                        std::size_t soff = 9U;
                        if (slen == 0x0fU && ob.size() >= 11U && ob[9U] == std::byte{0x10}) {
                            slen = std::to_integer<std::uint8_t>(ob[10U]);
                            soff = 11U;
                        }
                        if (slen > 0U && soff + slen <= ob.size()) {
                            if (const auto it = state->windows.find(wid); it != state->windows.end()) {
                                it->second.title.assign(
                                    reinterpret_cast<const char*>(ob.data() + soff), slen);
                                it->second.has_explicit_title = true;
                            }
                        }
                    }
                }
            }
            send_simple_reply(ctx, req.reply_port, req.message_id, 0U);
            return kMachMsgSuccess;
        }
        case kSlsBindCaContextMsgId: {
            if (req.bytes.size() >= 40U) {
                const std::uint32_t wid = read_u32(req.bytes, 32U);
                const std::uint32_t ca_ctx = read_u32(req.bytes, 36U);
                if (const auto it = state->windows.find(wid); it != state->windows.end()) {
                    it->second.ca_ctx_id = ca_ctx;
                    state->ca_ctx_to_wid[ca_ctx] = wid;
                }
            }
            send_simple_reply(ctx, req.reply_port, req.message_id, 0U);
            return kMachMsgSuccess;
        }
        case kSlsTransactionPostCommitMsgId: {
            if (req.complex && req.bytes.size() >= 40U) {
                const std::uint32_t completion_port = read_u32(req.bytes, 28U);
                if (completion_port != 0U) {
                    std::vector<std::byte> done(32U, std::byte{0});
                    const std::uint32_t bits = static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U;
                    write_u32(done, 0U, bits);
                    write_u32(done, 4U, 32U);
                    write_u32(done, 12U, completion_port);
                    write_u32(done, 20U, 0x77ccU);
                    write_u32(done, 24U, 1U);
                    (void)ctx.enqueue_host_reply(completion_port, std::move(done), 0U);
                }
            }
            state->poll_and_queue_host_events(ctx);
            return kMachMsgSuccess;
        }
        case kSlsSnarfDatagramsMsgId: {
            // _CGSSnarfAndDispatchDatagrams (0x75a5 -> reply 0x7609):
            // Drain any pending host input events and return packed SkyLight datagrams
            // ({ u32 type=0, u32 len, u8 payload[len] }) via a 56-byte complex OOL reply.
            state->poll_and_queue_host_events(ctx);
            std::vector<std::byte> datagram_buf;
            while (!state->pending_datagrams.empty()) {
                const auto& ev = state->pending_datagrams.front();
                append_u32(datagram_buf, 0U); // kCGSDatagramTypeEvent
                append_u32(datagram_buf, static_cast<std::uint32_t>(ev.size()));
                datagram_buf.insert(datagram_buf.end(), ev.begin(), ev.end());
                state->pending_datagrams.pop_front();
            }
            if (req.reply_port != 0U) {
                const auto total_len = static_cast<std::uint32_t>(datagram_buf.size());
                std::vector<std::byte> reply(56U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 56U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsSnarfDatagramsMsgId + 100U); // 0x7609
                write_u32(reply, 24U, 1U);
                reply[37U] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY
                reply[39U] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
                write_u32(reply, 40U, total_len);
                reply[48U] = std::byte{1}; // NDR
                write_u32(reply, 52U, total_len);
                std::vector<MachMessageOolMemory> ool;
                if (total_len > 0U) {
                    ool.push_back(MachMessageOolMemory{std::move(datagram_buf), 28U, 0U, 1U});
                }
                (void)ctx.enqueue_ool_reply(req.reply_port, std::move(reply), std::move(ool));
            }
            return kMachMsgSuccess;
        }
        case kSlsCreateLayerContextMsgId: {
            const auto ctx_id = state->next_ca_ctx_id++;
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(52U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 52U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsCreateLayerContextMsgId + 100U);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, state->ca_server_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                reply[44U] = std::byte{1};
                write_u32(reply, 48U, ctx_id);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        case kSlsSetNotificationsMsgId:
        case kSlsEnableOcclusionNotifMsgId:
        case kSlsEnableWindowModNotifMsgId:
        case kSlsSetProcessNotifyInterestsMsgId:
        case kSlsSetConnectionNotifyInterestsMsgId:
        case kSlsTransactionCommitSyncMsgId:
            if (req.message_id == kSlsTransactionCommitSyncMsgId) {
                parse_sls_transaction_origins(*state, req.bytes);
            }
            send_simple_reply(ctx, req.reply_port, req.message_id, 0U);
            return kMachMsgSuccess;
        case kSlsGetUnifiedKeyMappingMsgId:
        case kSlsGetAppearanceThemeLegacyMsgId:
        case kSlsGetSystemUIHasRtlMsgId:
        case kSlsGetSpaceNeedsSafeApertureMsgId:
        case kSlsGetSessionUidMsgId:
        case kSlsGetDebugOptionsMsgId:
        case kSlsWindowIsOrderedInMsgId: {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(40U, std::byte{0});
                const std::uint32_t bits = static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U;
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 40U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, req.message_id + 100U);
                reply[28U] = std::byte{1};
                write_u32(reply, 32U, 0U);
                std::uint32_t out_val = 0U;
                if (req.message_id == kSlsGetUnifiedKeyMappingMsgId ||
                    req.message_id == kSlsWindowIsOrderedInMsgId) {
                    out_val = 1U;
                } else if (req.message_id == kSlsGetSessionUidMsgId) {
                    out_val = 501U;
                }
                write_u32(reply, 36U, out_val);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        case kSlsNewWindowMsgId: {
            const auto wid = state->next_wid++;
            WindowRecord rec{};
            rec.wid = wid;
            state->windows[wid] = std::move(rec);
            state->z_order.push_back(wid);
            if (state->primary_wid == 0U) state->primary_wid = wid;
            const auto win_shmem_port = ctx.register_host_memory_entry(
                std::vector<std::byte>(GuestAddressSpace::kPageSize, std::byte{0}));
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(68U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 68U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsNewWindowMsgId + 100U);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, win_shmem_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                reply[44U] = std::byte{1};
                write_u32(reply, 48U, wid);
                write_u32(reply, 52U, 1U);
                write_u32(reply, 56U, 0x00030007U);
                write_u32(reply, 60U, 0U);
                write_u32(reply, 64U, 0U);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        case kSlsGetDockRectWithOrientationMsgId:
        default:
            send_simple_reply(ctx, req.reply_port, req.message_id, kMigBadId);
            return kMachMsgSuccess;
        }
    };

    auto server_handler = [state, conn_handler](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
        if (req.message_id == kSlsGetServerVersionMsgId) {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(60U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 60U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsGetServerVersionMsgId + 100U);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, req.destination_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                reply[44U] = std::byte{1};
                write_u32(reply, 48U, 0x258U);
                write_u32(reply, 52U, 0U);
                reply[56U] = std::byte{1};
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kSlsGetSessionPortMsgId) {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(40U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 40U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsGetSessionPortMsgId + 100U);
                write_u32(reply, 24U, 1U);
                write_u32(reply, 28U, req.destination_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kSlsGetEventShmemMsgId) {
            if (state->event_shmem_port == 0U) {
                state->event_shmem_port = ctx.register_host_memory_entry(
                    std::vector<std::byte>(GuestAddressSpace::kPageSize * 4U, std::byte{0}));
            }
            if (state->event_notify_port == 0U) {
                state->event_notify_port = ctx.register_host_memory_entry(
                    std::vector<std::byte>(GuestAddressSpace::kPageSize * 4U, std::byte{0}));
            }
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(52U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 52U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsGetEventShmemMsgId + 100U);
                write_u32(reply, 24U, 2U);
                write_u32(reply, 28U, state->event_shmem_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                write_u32(reply, 40U, state->event_notify_port);
                reply[50U] = std::byte{kMachMsgTypeMoveSend};
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kSlsInitDisplayStateMsgId) {
            if (state->display_shmem0_port == 0U) {
                state->display_shmem0_port = ctx.register_host_memory_entry(
                    std::vector<std::byte>(GuestAddressSpace::kPageSize, std::byte{0}));
                state->display_shmem1_port = ctx.register_host_memory_entry(
                    std::vector<std::byte>(GuestAddressSpace::kPageSize * 4U, std::byte{0}));
                state->display_shmem2_port = ctx.register_host_memory_entry(
                    std::vector<std::byte>(GuestAddressSpace::kPageSize * 4U, std::byte{0}));
            }
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(64U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 64U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsInitDisplayStateMsgId + 100U);
                write_u32(reply, 24U, 3U);
                write_u32(reply, 28U, state->display_shmem0_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                write_u32(reply, 40U, state->display_shmem1_port);
                reply[50U] = std::byte{kMachMsgTypeMoveSend};
                write_u32(reply, 52U, state->display_shmem2_port);
                reply[62U] = std::byte{kMachMsgTypeMoveSend};
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kSlsGetDisplaySystemStateMsgId) {
            if (req.reply_port != 0U) {
                auto payload = encode_display_system_state(
                    state->display_generation, state->display_width, state->display_height);
                const auto payload_len = static_cast<std::uint32_t>(payload.size());
                std::vector<std::byte> reply(56U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 56U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsGetDisplaySystemStateMsgId + 100U);
                write_u32(reply, 24U, 1U);
                reply[37U] = std::byte{1};
                reply[39U] = std::byte{1};
                write_u32(reply, 40U, payload_len);
                reply[48U] = std::byte{1};
                write_u32(reply, 52U, payload_len);
                std::vector<MachMessageOolMemory> ool;
                ool.push_back(MachMessageOolMemory{std::move(payload), 28U, 0U, 1U});
                (void)ctx.enqueue_ool_reply(req.reply_port, std::move(reply), std::move(ool));
            }
            return kMachMsgSuccess;
        }
        if (req.message_id == kSlsNewConnectionPortMsgId) {
            // Capture client's event receive port from descriptor #0 or #1
            // (the other descriptor is task_self(), which is not a receive port).
            if (req.complex && req.bytes.size() >= 52U && read_u32(req.bytes, 24U) >= 2U) {
                const std::uint32_t d0 = read_u32(req.bytes, 28U);
                const std::uint32_t d1 = read_u32(req.bytes, 40U);
                if (ctx.is_receive_port(d0)) state->client_event_port = d0;
                else if (ctx.is_receive_port(d1)) state->client_event_port = d1;
            }
            const auto cid = state->next_cid++;
            const auto conn_port = ctx.register_host_service({}, conn_handler);
            const auto shmem_port = ctx.register_host_memory_entry(
                std::vector<std::byte>(GuestAddressSpace::kPageSize, std::byte{0}));
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(64U, std::byte{0});
                const std::uint32_t bits =
                    kMachMsgBitsComplex | (static_cast<std::uint32_t>(kMachMsgTypeMoveSendOnce) << 8U);
                write_u32(reply, 0U, bits);
                write_u32(reply, 4U, 64U);
                write_u32(reply, 12U, req.reply_port);
                write_u32(reply, 20U, kSlsNewConnectionPortMsgId + 100U);
                write_u32(reply, 24U, 2U);
                write_u32(reply, 28U, conn_port);
                reply[38U] = std::byte{kMachMsgTypeMoveSend};
                write_u32(reply, 40U, shmem_port);
                reply[50U] = std::byte{kMachMsgTypeMoveSend};
                reply[56U] = std::byte{1};
                write_u32(reply, 60U, cid);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply), 0U);
            }
            return kMachMsgSuccess;
        }
        return conn_handler(ctx, req);
    };
    return context.register_host_service("com.apple.windowserver.active", std::move(server_handler));
}

} // namespace macosarm
