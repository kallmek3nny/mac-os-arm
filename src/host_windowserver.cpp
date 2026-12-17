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
constexpr std::uint32_t kSlsSnarfDatagramsMsgId = 0x75a5U;             // 30117 -> reply 0x7609
constexpr std::uint32_t kSlsSetNotificationsMsgId = 0x75a7U;           // 30119
constexpr std::uint32_t kSlsGetAppearanceThemeLegacyMsgId = 0x75e0U;   // 30176
constexpr std::uint32_t kSlsCreateLayerContextMsgId = 0x7623U;         // 30243
constexpr std::uint32_t kSlsGetDockRectWithOrientationMsgId = 0x7627U; // 30247
constexpr std::uint32_t kSlsSetGestureEventSubmaskMsgId = 0x762bU;     // 30251 (one-way)
constexpr std::uint32_t kSlsNewWindowMsgId = 0x7637U;                  // 30263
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

[[nodiscard]] double read_f64(std::span<const std::byte> buf, std::size_t off) noexcept {
    return std::bit_cast<double>(read_u64(buf, off));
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

// Encode a macOS 27 SkyLight TokenizedCoding v2 SLSEventRecord (byte-for-byte
// verified against stock CoreGraphics CGEventCreateData / SkyLight _CGSDecodeEventRecord).
[[nodiscard]] std::vector<std::byte> encode_sls_mouse_event(
    std::uint32_t event_type, // 1=LeftMouseDown, 2=LeftMouseUp, 5=MouseMoved
    float screen_x, float screen_y,
    float win_x, float win_y,
    std::uint32_t window_id,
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
    tok_u32(0x00014000U, 0U);
    tok_u32(0x00014001U, 1U); // clickState = 1
    tok_u32(0x00014002U, (event_type == 1U || event_type == 3U || event_type == 6U) ? 0xffU : 0U); // pressure
    tok_u32(0x00014003U, (event_type == 3U || event_type == 4U) ? 1U : 0U); // buttonNumber
    tok_u32(0x00014004U, 0U);
    tok_u32(0x00014005U, 0U);
    tok_u32(0x00014006U, 0U);
    tok_u32(0x00014059U, 0U);
    tok_u32(0x0001405aU, 0U);
    tok_u32(0x0001405bU, window_id);  // windowUnderMousePointer
    tok_u32(0x0001405cU, window_id);  // windowUnderMousePointerThatCanHandleThisEvent
    tok_u32(0x0001406cU, (event_type == 1U || event_type == 6U) ? 1U : ((event_type == 3U) ? 2U : 0U)); // buttonMask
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
    tok_u32(0x0001403bU, modifiers | 0x20000000U);
    tok_u32(0x00014033U, window_id); // SLSEventRecord.window (CGSWindowID)
    tok_u32(0x00014034U, 0U);
    tok_u32(0x0001406aU, 0U);
    tok_u32(0x0001406bU, 0U);
    tok_u32(0x00014009U, keycode);
    tok_u32(0x00014008U, 0U);
    tok_u32(0x0001400aU, 0xc6U);
    tok_u32(0x0001404cU, 0U);
    tok_u32(0x0001404dU, char_code);
    tok_u32(0x0001404eU, char_code);
    tok_u32(0x0001404fU, 0U);
    tok_u32(0x00014050U, char_code != 0U ? 0x30U : 0x20U);
    tok_u32(0x00014051U, 0U);
    tok_u32(0x0001405bU, window_id);
    tok_u32(0x0001407fU, 0U);
    tok_u32(0x00014080U, 0U);
    if (char_code != 0U) {
        tok_u32(0x00014052U, char_code);
    } else {
        append_u32_be(out, 0x00004052U);
    }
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
    tok_u32(0x0001405dU, static_cast<std::uint32_t>(delta_y * 65536));  // FixedPtDeltaAxis1 (16.16)
    tok_u32(0x0001405eU, 0U);                                           // FixedPtDeltaAxis2
    tok_u32(0x00014060U, static_cast<std::uint32_t>(delta_y * 10));     // PointDeltaAxis1 (px)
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
    std::int32_t screen_x{100};
    std::int32_t screen_y{412}; // 800 - (100 + 288)
    std::uint32_t width{420U};
    std::uint32_t height{288U};
    std::string title{"macOS 27 Window"};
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
    std::uint32_t primary_wid{0U};
    bool left_button_down{false};
    std::deque<std::vector<std::byte>> pending_datagrams;
    std::vector<ParsedCaLayer> retained_layers;
    std::vector<ParsedCaImage> retained_images;
    HostFramebufferCallback on_present;
    HostEventPollCallback on_poll_event;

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
        const std::uint32_t wid = primary_wid != 0U ? primary_wid : 100U;
        const auto win_it = windows.find(wid);
        const float wx0 = win_it != windows.end() ? static_cast<float>(win_it->second.screen_x) : 100.0f;
        const float wy0 = win_it != windows.end() ? static_cast<float>(win_it->second.screen_y) : 412.0f;

        bool queued_any = false;
        for (int limit = 0; limit < 16; ++limit) {
            const HostInputEvent ev = on_poll_event(0U);
            if (ev.kind == HostInputEvent::kNone) break;
            const std::uint64_t ts = (++event_seq) * 1000000ULL;
            if (ev.kind == HostInputEvent::kMouseDown || ev.kind == HostInputEvent::kMouseUp ||
                ev.kind == HostInputEvent::kMouseMove) {
                std::uint32_t et = 5U; // MouseMoved
                if (ev.kind == HostInputEvent::kMouseDown) {
                    const bool right = ev.button_or_key == 1U;
                    et = right ? 3U : 1U;
                    if (!right) left_button_down = true;
                } else if (ev.kind == HostInputEvent::kMouseUp) {
                    const bool right = ev.button_or_key == 1U;
                    et = right ? 4U : 2U;
                    if (!right) left_button_down = false;
                } else if (left_button_down) {
                    et = 6U; // LeftMouseDragged
                }
                const float lx = static_cast<float>(ev.x);
                const float ly = static_cast<float>(ev.y);
                const float sx = wx0 + lx;
                const float sy = wy0 + ly;
                // SLSEventRecord.windowLocation (token 0x39) uses top-left window coordinates;
                // NSEvent flips it to Cocoa bottom-left via (windowHeight - windowLocation.y).
                pending_datagrams.push_back(encode_sls_mouse_event(et, sx, sy, lx, ly, wid, ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kScroll) {
                const float lx = static_cast<float>(ev.x);
                const float ly = static_cast<float>(ev.y);
                const auto dy = static_cast<std::int32_t>(ev.button_or_key);
                pending_datagrams.push_back(encode_sls_scroll_event(wx0 + lx, wy0 + ly, lx, ly, dy, wid, ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kKeyDown || ev.kind == HostInputEvent::kKeyUp) {
                const std::uint32_t et = ev.kind == HostInputEvent::kKeyDown ? 10U : 11U;
                pending_datagrams.push_back(encode_sls_key_event(et, ev.button_or_key, ev.char_code, wid, ts, ev.modifiers));
                queued_any = true;
            } else if (ev.kind == HostInputEvent::kClose) {
                // Deliver Cmd+Q (keycode 12 = 'q', NSEventModifierFlagCommand = 0x100108)
                // so unmodified AppKit apps terminate cleanly from [NSApp run].
                pending_datagrams.push_back(encode_sls_key_event(10U, 12U, 'q', wid, ts, 0x100108U));
                pending_datagrams.push_back(encode_sls_key_event(11U, 12U, 'q', wid, ts + 500000ULL, 0x100108U));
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

void refresh_iosurface_images(
    WindowServerState& state,
    MachContext& ctx,
    GuestAddressSpace& address_space,
    std::span<const std::uint32_t> attached_ports,
    std::uint32_t win_h) {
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

        ParsedCaImage img{};
        img.width = surf->width;
        img.height = surf->height;
        img.format = (surf->pixel_format == 0x52474241U /* 'RGBA' */) ? 16U : 2U /* BGRA */;
        img.rowbytes = surf->bytes_per_row;
        img.dst_x = -1;
        img.dst_y = -1;
        for (int pass = 0; pass < 2 && img.dst_x < 0; ++pass) {
            for (const auto& rl : state.retained_layers) {
                if (pass == 0 && rl.label.empty()) continue;
                if (static_cast<std::uint32_t>(std::lround(rl.width)) == surf->width &&
                    static_cast<std::uint32_t>(std::lround(rl.height)) == surf->height) {
                    img.dst_x = static_cast<std::int32_t>(std::lround(rl.pos_x));
                    img.dst_y = static_cast<std::int32_t>(win_h) -
                        static_cast<std::int32_t>(std::lround(rl.pos_y + rl.height));
                    break;
                }
            }
        }
        img.pixels = std::move(px_data);
        bool replaced = false;
        for (auto& existing : state.retained_images) {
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
            state.retained_images.push_back(std::move(img));
            if (state.retained_images.size() > 32U) {
                state.retained_images.erase(state.retained_images.begin());
            }
        }
    }
}

void present_window_framebuffer(
    WindowServerState& state,
    std::uint32_t win_w,
    std::uint32_t win_h) {
    if (!state.on_present) return;
    if (const auto it = state.windows.find(state.primary_wid); it != state.windows.end()) {
        it->second.width = win_w;
        it->second.height = win_h;
    }

    // 2. Composite the macOS 27 Aqua NSWindow + sublayers + real CoreAnimation pixel bitmaps.
    HostFramebuffer fb{};
    fb.width = std::clamp(win_w, 64U, 1920U);
    fb.height = std::clamp(win_h, 64U, 1200U);
    fb.stride = fb.width * 4U;
    fb.title = "macOS 27 SkyLight Window";
    fb.rgba.assign(static_cast<std::size_t>(fb.stride) * fb.height, 255U);

    // Base macOS Aqua window surface (#ECECEF)
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 0,
                      static_cast<std::int32_t>(fb.width), static_cast<std::int32_t>(fb.height),
                      0, 236U, 236U, 239U, 255U);
    // Titlebar band (top 28px) + hairline divider
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 0,
                      static_cast<std::int32_t>(fb.width), 28, 0, 226U, 226U, 232U, 255U);
    fill_rounded_rect(fb.rgba, fb.width, fb.height, 0, 28,
                      static_cast<std::int32_t>(fb.width), 1, 0, 200U, 200U, 208U, 255U);
    // macOS traffic-light window controls (close / minimize / zoom)
    fill_circle(fb.rgba, fb.width, fb.height, 16, 14, 6, 255U, 95U, 86U);
    fill_circle(fb.rgba, fb.width, fb.height, 36, 14, 6, 255U, 189U, 46U);
    fill_circle(fb.rgba, fb.width, fb.height, 56, 14, 6, 39U, 201U, 63U);

    // Render retained AppKit control layers (NSButton / bezels) at their exact Cocoa-flipped coordinates.
    for (const auto& layer : state.retained_layers) {
        if (layer.width >= static_cast<double>(fb.width) - 2.0 &&
            layer.height >= static_cast<double>(fb.height) - 32.0) {
            continue;
        }
        if (layer.label == "NSButton" || layer.label == "NSTextField") {
            const std::int32_t bx = static_cast<std::int32_t>(std::lround(layer.pos_x));
            const std::int32_t by = static_cast<std::int32_t>(fb.height) -
                static_cast<std::int32_t>(std::lround(layer.pos_y + layer.height));
            const std::int32_t bw = static_cast<std::int32_t>(std::lround(layer.width));
            const std::int32_t bh = static_cast<std::int32_t>(std::lround(layer.height));
            if (by >= 28 && by + bh <= static_cast<std::int32_t>(fb.height)) {
                const bool is_tf = layer.label == "NSTextField";
                fill_rounded_rect(fb.rgba, fb.width, fb.height, bx, by, bw, bh, is_tf ? 4 : 6,
                                  is_tf ? 160U : 174U, is_tf ? 164U : 176U, is_tf ? 174U : 184U, 255U);
                fill_rounded_rect(fb.rgba, fb.width, fb.height, bx + 1, by + 1, bw - 2, bh - 2, is_tf ? 3 : 5,
                                  is_tf ? 255U : 250U, is_tf ? 255U : 250U, is_tf ? 255U : 252U, 255U);
            }
        }
    }

    // Blit every real decoded CoreAnimation pixel bitmap (CA::Render::Image / Shmem / IOSurface)!
    for (const auto& img : state.retained_images) {
        std::int32_t ox = img.dst_x;
        std::int32_t oy = img.dst_y;
        if (img.format == 9U && img.height <= 32U) {
            if (ox < 0 || oy < 0 || oy > static_cast<std::int32_t>(fb.height)) {
                ox = std::max<std::int32_t>(72, (static_cast<std::int32_t>(fb.width) - static_cast<std::int32_t>(img.width)) / 2);
                oy = std::max<std::int32_t>(2, (28 - static_cast<std::int32_t>(img.height)) / 2);
            }
        } else if (ox < 0 || oy < 0) {
            ox = 0;
            oy = 0;
        }
        for (std::uint32_t y = 0U; y < img.height; ++y) {
            const std::size_t row_off = static_cast<std::size_t>(y) * img.rowbytes;
            if (row_off >= img.pixels.size()) break;
            for (std::uint32_t x = 0U; x < img.width; ++x) {
                if (img.format == 9U) {
                    if (row_off + x >= img.pixels.size()) break;
                    const auto a = std::to_integer<std::uint8_t>(img.pixels[row_off + x]);
                    blend_pixel(fb.rgba, fb.width, fb.height, ox + static_cast<std::int32_t>(x),
                                oy + static_cast<std::int32_t>(y), 32U, 32U, 36U, a);
                } else if (row_off + static_cast<std::size_t>(x) * 4U + 3U < img.pixels.size()) {
                    const std::size_t p = row_off + static_cast<std::size_t>(x) * 4U;
                    const auto b0 = std::to_integer<std::uint8_t>(img.pixels[p + 0U]);
                    const auto b1 = std::to_integer<std::uint8_t>(img.pixels[p + 1U]);
                    const auto b2 = std::to_integer<std::uint8_t>(img.pixels[p + 2U]);
                    const auto b3 = std::to_integer<std::uint8_t>(img.pixels[p + 3U]);
                    std::uint8_t r = b2, g = b1, b = b0, a = b3;
                    if (img.format == 16U || img.format == 18U) {
                        r = b0; g = b1; b = b2; a = (img.format == 18U) ? 255U : b3;
                    } else if (img.format == 1U || img.format == 3U) {
                        a = 255U;
                    }
                    blend_pixel(fb.rgba, fb.width, fb.height, ox + static_cast<std::int32_t>(x),
                                oy + static_cast<std::int32_t>(y), r, g, b, a);
                }
            }
        }
    }

    state.on_present(std::move(fb));
}

void composite_ca_commit(
    WindowServerState& state,
    MachContext& ctx,
    const HostMachRequest& req,
    std::span<const std::byte> stream) {
    if (!state.on_present || stream.size() < 64U) return;

    const auto attached_ports = extract_mach_port_descriptors(req.bytes);
    std::size_t port_cursor = 0U;

    // 1a. First pass: scan all CA::Render::Layer records (0x1e) so parent view
    //     layers (encoded post-order after child backing layers) are available
    //     for matching CA::Render::Image coordinates.
    std::vector<ParsedCaLayer> layers;
    std::uint32_t win_w = 420U;
    std::uint32_t win_h = 288U;
    if (const auto it = state.windows.find(state.primary_wid); it != state.windows.end()) {
        win_w = it->second.width;
        win_h = it->second.height;
    }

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
        // Peek forward briefly for an ASCII CA::Render::String layer name.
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
                        layer.label.assign(
                            reinterpret_cast<const char*>(stream.data() + k + 5U), slen);
                        break;
                    }
                }
            }
        }
        if (bw >= 200.0 && bh >= 120.0 && (layer.label.empty() || layer.label.find("Window") != std::string::npos || layer.label == "NSThemeFrame")) {
            win_w = static_cast<std::uint32_t>(std::lround(bw));
            win_h = static_cast<std::uint32_t>(std::lround(bh));
        }
        // Retain/update layer geometry across incremental CoreAnimation commits.
        const auto lx = std::lround(layer.pos_x);
        const auto ly = std::lround(layer.pos_y);
        const auto lw = std::lround(layer.width);
        const auto lh = std::lround(layer.height);
        bool updated = false;
        for (auto& existing : state.retained_layers) {
            if (std::lround(existing.pos_x) == lx && std::lround(existing.pos_y) == ly &&
                std::lround(existing.width) == lw && std::lround(existing.height) == lh) {
                if (!layer.label.empty()) existing.label = layer.label;
                updated = true;
                break;
            }
        }
        if (!updated) {
            state.retained_layers.push_back(layer);
            if (state.retained_layers.size() > 64U) {
                state.retained_layers.erase(state.retained_layers.begin());
            }
        }
        layers.push_back(std::move(layer));
    }

    // 1b. Second pass: scan CA::Render::Image records (0x17) and decode shmem bitmaps.
    for (std::size_t i = 0U; i + 32U <= stream.size(); ++i) {
        if (stream[i] != std::byte{0x17}) continue;
        const std::uint32_t img_flags = read_u32(stream, i + 1U);
        const std::uint8_t fmt = std::to_integer<std::uint8_t>(stream[i + 5U]);
        const std::uint8_t mip = std::to_integer<std::uint8_t>(stream[i + 6U]);
        const std::uint32_t iw = read_u32(stream, i + 7U);
        const std::uint32_t ih = read_u32(stream, i + 11U);
        if (mip < 1U || mip > 4U || iw < 1U || iw > 2048U || ih < 1U || ih > 2048U || fmt >= 32U) continue;
        const std::uint64_t rb = read_u64(stream, i + 15U);
        const std::size_t after_rb = i + 15U + 8U * mip;
        if (rb < iw || rb > static_cast<std::uint64_t>(iw) * 16U || after_rb + 16U > stream.size() ||
            stream[after_rb] != std::byte{1}) {
            continue;
        }
        std::size_t sh_off = after_rb + 1U;
        const std::uint8_t sh_tag = std::to_integer<std::uint8_t>(stream[sh_off]);
        if (sh_tag == 0xfeU && sh_off + 14U < stream.size()) {
            sh_off += 13U; // 0xfe + u64 id + u32 flags
        }
        if (sh_off + 13U > stream.size() || stream[sh_off] != std::byte{0x35}) continue;
        const std::uint32_t sh_flags = read_u32(stream, sh_off + 1U);
        const std::uint64_t sh_size = read_u64(stream, sh_off + 5U);
        std::vector<std::byte> px_data;
        const std::size_t need = static_cast<std::size_t>(rb) * ih;
        if ((sh_flags & 3U) != 0U) {
            while (port_cursor < attached_ports.size() && !ctx.guest_memory_entry(attached_ports[port_cursor])) {
                ++port_cursor;
            }
            if (port_cursor < attached_ports.size() && req.address_space != nullptr) {
                const auto mem_port = attached_ports[port_cursor++];
                if (const auto entry = ctx.guest_memory_entry(mem_port)) {
                    // CABackingStore shared memory begins with a 256-byte metadata header
                    // (sh_size == header + rowbytes * height). Skip it to read pixel row 0.
                    const std::size_t sh_header =
                        (sh_size > need && sh_size - need <= 4096U)
                            ? static_cast<std::size_t>(sh_size - need)
                            : 0U;
                    if (entry->size >= sh_header + need && need <= 16U * 1024U * 1024U) {
                        px_data.resize(need);
                        if (!req.address_space->read(entry->address + sh_header, px_data)) {
                            px_data.clear();
                        }
                    }
                }
            }
        } else if (sh_size >= need && sh_off + 13U + sh_size <= stream.size()) {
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
        // Match against a named NSView / control layer of identical dimensions.
        for (const auto& rl : state.retained_layers) {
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
        static_cast<void>(img_flags);
        bool replaced = false;
        for (auto& existing : state.retained_images) {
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
            state.retained_images.push_back(std::move(img));
            if (state.retained_images.size() > 32U) {
                state.retained_images.erase(state.retained_images.begin());
            }
        }
    }

    // 1c. Third pass: resolve zero-copy IOSurface layers attached to CARenderServer
    //     commits (CALayer.contents = IOSurface) AND CAMetalLayer drawables presented
    //     via MTLCommandBuffer presentDrawable:.
    if (req.address_space != nullptr) {
        refresh_iosurface_images(state, ctx, *req.address_space, attached_ports, win_h);
    }

    if (layers.empty() && state.retained_layers.empty() && state.retained_images.empty()) return;

    present_window_framebuffer(state, win_w, win_h);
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
            if (!state->on_present || state->retained_layers.empty()) return;
            std::uint32_t win_w = 420U, win_h = 288U;
            if (const auto it = state->windows.find(state->primary_wid); it != state->windows.end()) {
                win_w = it->second.width;
                win_h = it->second.height;
            }
            refresh_iosurface_images(*state, *ctx_ptr, vm, {}, win_h);
            present_window_framebuffer(*state, win_w, win_h);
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
            state->windows[wid] = rec;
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
