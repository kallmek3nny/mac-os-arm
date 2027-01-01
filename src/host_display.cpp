#include "macosarm/host_display.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace macosarm {
namespace {

void append_be32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
}

[[nodiscard]] std::uint32_t crc32_bytes(std::span<const std::uint8_t> data) noexcept {
    std::uint32_t crc = 0xffffffffU;
    for (std::uint8_t b : data) {
        crc ^= b;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 1U) ? ((crc >> 1U) ^ 0xedb88320U) : (crc >> 1U);
        }
    }
    return ~crc;
}

void append_png_chunk(
    std::vector<std::uint8_t>& out,
    const char type[4],
    std::span<const std::uint8_t> payload) {
    append_be32(out, static_cast<std::uint32_t>(payload.size()));
    const std::size_t type_start = out.size();
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(type[i]));
    out.insert(out.end(), payload.begin(), payload.end());
    const auto crc = crc32_bytes(std::span<const std::uint8_t>{out.data() + type_start, 4U + payload.size()});
    append_be32(out, crc);
}

[[nodiscard]] std::vector<std::uint8_t> zlib_store(std::span<const std::uint8_t> raw) {
    // Valid RFC 1950 zlib stream containing RFC 1951 stored (uncompressed) blocks.
    std::vector<std::uint8_t> z;
    z.reserve(raw.size() + (raw.size() / 65535U + 1U) * 5U + 6U);
    z.push_back(0x78U); // CMF: deflate, 32K window
    z.push_back(0x01U); // FLG: no dict, check bits (0x7801 % 31 == 0)

    std::size_t offset = 0;
    do {
        const std::size_t chunk = std::min<std::size_t>(65535U, raw.size() - offset);
        const bool final_block = (offset + chunk) >= raw.size();
        z.push_back(final_block ? 0x01U : 0x00U);
        const auto len = static_cast<std::uint16_t>(chunk);
        const auto nlen = static_cast<std::uint16_t>(~len);
        z.push_back(static_cast<std::uint8_t>(len & 0xffU));
        z.push_back(static_cast<std::uint8_t>((len >> 8U) & 0xffU));
        z.push_back(static_cast<std::uint8_t>(nlen & 0xffU));
        z.push_back(static_cast<std::uint8_t>((nlen >> 8U) & 0xffU));
        z.insert(z.end(), raw.begin() + static_cast<std::ptrdiff_t>(offset),
                 raw.begin() + static_cast<std::ptrdiff_t>(offset + chunk));
        offset += chunk;
    } while (offset < raw.size());

    std::uint32_t s1 = 1U;
    std::uint32_t s2 = 0U;
    for (std::uint8_t b : raw) {
        s1 = (s1 + b) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    append_be32(z, (s2 << 16U) | s1);
    return z;
}

// The Win32 presenter stretches the entire guest framebuffer into the client
// rectangle. Keep the inverse transform and button lifetime testable headlessly.
struct DisplayInput {
    std::deque<HostInputEvent> events;
    std::uint32_t held{};
    std::int32_t last_x{}, last_y{};
    std::uint32_t last_modifiers{};

    static std::int32_t scale(std::int32_t position, std::uint32_t extent, std::uint32_t client) noexcept {
        const auto product = static_cast<std::int64_t>(position) * extent;
        // Floor negative fractions as well: one pixel left of the client
        // must remain outside after downscaling.
        const auto value = product / client - (product % client < 0 ? 1 : 0);
        return static_cast<std::int32_t>(std::clamp<std::int64_t>(value, INT32_MIN, INT32_MAX));
    }

    bool pointer(HostInputEvent ev, std::uint32_t client_width, std::uint32_t client_height,
                 std::uint32_t width, std::uint32_t height) {
        const bool down = ev.kind == HostInputEvent::kMouseDown;
        const bool up = ev.kind == HostInputEvent::kMouseUp;
        if (!down && !up && ev.kind != HostInputEvent::kMouseMove && ev.kind != HostInputEvent::kScroll) return false;
        std::uint32_t bit = 0;
        if (down || up) {
            if (ev.button_or_key > 1U) return false;
            bit = 1U << ev.button_or_key;
            const bool pressed = (held & bit) != 0;
            if ((down && pressed) || (up && !pressed)) return false;
        }
        if (client_width && client_height && width && height) {
            ev.x = scale(ev.x, width, client_width);
            ev.y = scale(ev.y, height, client_height);
        } else {
            if (!up) return false;
            ev.x = last_x;
            ev.y = last_y;
        }
        events.push_back(ev);
        last_x = ev.x;
        last_y = ev.y;
        last_modifiers = ev.modifiers;
        if (down) held |= bit;
        if (up) held &= ~bit;
        return true;
    }

    void cancel() {
        for (unsigned button = 0; button < 2; ++button) {
            if (!(held & (1U << button))) continue;
            events.push_back({HostInputEvent::kMouseUp, last_x, last_y, button, last_modifiers, 0});
            held &= ~(1U << button);
        }
    }
};

#ifdef _WIN32
struct Win32PresentState {
    std::uint32_t width{};
    std::uint32_t height{};
    std::vector<std::uint8_t> bgra;
    DisplayInput* input{};
    bool closed{};
};

void rgba_to_bgra(const HostFramebuffer& fb, std::vector<std::uint8_t>& bgra) {
    const std::uint32_t stride = fb.stride ? fb.stride : fb.width * 4U;
    bgra.resize(static_cast<std::size_t>(fb.width) * fb.height * 4U);
    for (std::uint32_t y = 0; y < fb.height; ++y) {
        for (std::uint32_t x = 0; x < fb.width; ++x) {
            const std::size_t src = static_cast<std::size_t>(y) * stride + static_cast<std::size_t>(x) * 4U;
            const std::size_t dst = (static_cast<std::size_t>(y) * fb.width + x) * 4U;
            bgra[dst + 0U] = fb.rgba[src + 2U];
            bgra[dst + 1U] = fb.rgba[src + 1U];
            bgra[dst + 2U] = fb.rgba[src + 0U];
            bgra[dst + 3U] = fb.rgba[src + 3U];
        }
    }
}

[[nodiscard]] std::uint32_t win32_modifiers() noexcept {
    std::uint32_t m = 0;
    if (GetKeyState(VK_SHIFT) & 0x8000) m |= 1U << 17U;
    if (GetKeyState(VK_CONTROL) & 0x8000) m |= 1U << 18U;
    if (GetKeyState(VK_MENU) & 0x8000) m |= 1U << 19U;
    if ((GetKeyState(VK_LWIN) & 0x8000) || (GetKeyState(VK_RWIN) & 0x8000)) m |= 1U << 20U;
    return m;
}

[[nodiscard]] std::uint32_t win32_vk_to_macos_keycode(WPARAM vk) noexcept {
    switch (vk) {
    case 'A': return 0x00U; case 'S': return 0x01U; case 'D': return 0x02U; case 'F': return 0x03U;
    case 'H': return 0x04U; case 'G': return 0x05U; case 'Z': return 0x06U; case 'X': return 0x07U;
    case 'C': return 0x08U; case 'V': return 0x09U; case 'B': return 0x0bU; case 'Q': return 0x0cU;
    case 'W': return 0x0dU; case 'E': return 0x0eU; case 'R': return 0x0fU; case 'Y': return 0x10U;
    case 'T': return 0x11U; case '1': return 0x12U; case '2': return 0x13U; case '3': return 0x14U;
    case '4': return 0x15U; case '6': return 0x16U; case '5': return 0x17U; case VK_OEM_PLUS: return 0x18U;
    case '9': return 0x19U; case '7': return 0x1aU; case VK_OEM_MINUS: return 0x1bU; case '8': return 0x1cU;
    case '0': return 0x1dU; case VK_OEM_6: return 0x1eU; case 'O': return 0x1fU; case 'U': return 0x20U;
    case VK_OEM_4: return 0x21U; case 'I': return 0x22U; case 'P': return 0x23U; case VK_RETURN: return 0x24U;
    case 'L': return 0x25U; case 'J': return 0x26U; case VK_OEM_7: return 0x27U; case 'K': return 0x28U;
    case VK_OEM_1: return 0x29U; case VK_OEM_5: return 0x2aU; case VK_OEM_COMMA: return 0x2bU; case VK_OEM_2: return 0x2cU;
    case 'N': return 0x2dU; case 'M': return 0x2eU; case VK_OEM_PERIOD: return 0x2fU; case VK_TAB: return 0x30U;
    case VK_SPACE: return 0x31U; case VK_OEM_3: return 0x32U; case VK_BACK: return 0x33U; case VK_ESCAPE: return 0x35U;
    case VK_DELETE: return 0x75U; case VK_HOME: return 0x73U; case VK_END: return 0x77U;
    case VK_PRIOR: return 0x74U; case VK_NEXT: return 0x79U;
    case VK_LEFT: return 0x7bU; case VK_RIGHT: return 0x7cU; case VK_DOWN: return 0x7dU; case VK_UP: return 0x7eU;
    case VK_F1: return 0x7aU; case VK_F2: return 0x78U; case VK_F3: return 0x63U; case VK_F4: return 0x76U;
    case VK_F5: return 0x60U; case VK_F6: return 0x61U; case VK_F7: return 0x62U; case VK_F8: return 0x64U;
    case VK_F9: return 0x65U; case VK_F10: return 0x6dU; case VK_F11: return 0x67U; case VK_F12: return 0x6fU;
    default: return static_cast<std::uint32_t>(vk & 0x7fU);
    }
}

LRESULT CALLBACK present_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_NCCREATE) {
        const auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return TRUE;
    }
    auto* state = reinterpret_cast<Win32PresentState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        if (state && !state->bgra.empty()) {
            BITMAPINFO bmi{};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = static_cast<LONG>(state->width);
            bmi.bmiHeader.biHeight = -static_cast<LONG>(state->height); // top-down
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            RECT rc{};
            GetClientRect(hwnd, &rc);
            StretchDIBits(hdc, 0, 0, rc.right - rc.left, rc.bottom - rc.top,
                          0, 0, static_cast<int>(state->width), static_cast<int>(state->height),
                          state->bgra.data(), &bmi, DIB_RGB_COLORS, SRCCOPY);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_RBUTTONDOWN:
    case WM_RBUTTONUP:
    case WM_MOUSEMOVE:
    case WM_MOUSEWHEEL:
        if (state && state->input) {
            auto& input = *state->input;
            POINT pt{static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))};
            HostInputEvent ev{};
            if (msg == WM_MOUSEWHEEL) {
                const int wheel = GET_WHEEL_DELTA_WPARAM(wparam);
                if (!wheel || !ScreenToClient(hwnd, &pt)) return 0;
                ev.kind = HostInputEvent::kScroll;
                ev.button_or_key = static_cast<std::uint32_t>(wheel / 40 != 0 ? wheel / 40 : (wheel > 0 ? 1 : -1));
            } else {
                ev.kind = msg == WM_MOUSEMOVE ? HostInputEvent::kMouseMove :
                    (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN ? HostInputEvent::kMouseDown : HostInputEvent::kMouseUp);
                ev.button_or_key = msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP ? 1U : 0U;
            }
            ev.x = pt.x;
            ev.y = pt.y;
            ev.modifiers = win32_modifiers();
            RECT client{};
            if (!GetClientRect(hwnd, &client) || client.right <= 0 || client.bottom <= 0) client = {};
            const auto previous = input.held;
            if (!input.pointer(ev, client.right, client.bottom, state->width, state->height)) return 0;
            if (!previous && input.held) {
                SetCapture(hwnd);
                if (GetCapture() != hwnd) input.cancel();
            } else if (previous && !input.held && GetCapture() == hwnd) {
                ReleaseCapture();
            }
        }
        return 0;
    case WM_CAPTURECHANGED:
    case WM_CANCELMODE:
    case WM_KILLFOCUS:
        if (state && state->input && state->input->held) {
            state->input->cancel();
            if (msg != WM_CAPTURECHANGED && GetCapture() == hwnd) ReleaseCapture();
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    case WM_KEYDOWN:
        if (state && state->input) {
            const std::uint32_t keycode = win32_vk_to_macos_keycode(wparam);
            const std::uint32_t ch = (wparam == VK_ESCAPE) ? 0x1bU :
                                     (wparam == VK_RETURN) ? '\r' :
                                     (wparam == VK_BACK) ? 0x7fU :
                                     (wparam == VK_TAB) ? '\t' : 0U;
            state->input->events.push_back({HostInputEvent::kKeyDown, 0, 0, keycode, win32_modifiers(), ch});
        }
        return 0;
    case WM_KEYUP:
        if (state && state->input) {
            state->input->events.push_back({HostInputEvent::kKeyUp, 0, 0, win32_vk_to_macos_keycode(wparam), win32_modifiers(), 0U});
        }
        return 0;
    case WM_CHAR:
        if (state && state->input && !state->input->events.empty() &&
            state->input->events.back().kind == HostInputEvent::kKeyDown && state->input->events.back().char_code == 0U) {
            state->input->events.back().char_code = static_cast<std::uint32_t>(wparam);
        }
        return 0;
    case WM_TIMER:
        DestroyWindow(hwnd);
        return 0;
    case WM_CLOSE:
        if (state && state->input) {
            state->input->cancel();
            if (GetCapture() == hwnd) ReleaseCapture();
            state->input->events.push_back({HostInputEvent::kClose, 0, 0, 0U, 0U, 0U});
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (state && state->input) state->input->cancel();
        if (state) state->closed = true;
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
}
#endif

} // namespace

bool write_rgba_png(
    const std::filesystem::path& output_path,
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t stride,
    std::span<const std::uint8_t> rgba,
    std::string* error) {
    if (width == 0U || height == 0U || width > 8192U || height > 8192U) {
        if (error) *error = "invalid PNG dimensions";
        return false;
    }
    if (stride == 0U) stride = width * 4U;
    if (stride < width * 4U || rgba.size() < static_cast<std::size_t>(stride) * height) {
        if (error) *error = "RGBA buffer too small for dimensions";
        return false;
    }

    const std::size_t row_bytes = static_cast<std::size_t>(width) * 4U;
    std::vector<std::uint8_t> scanlines;
    scanlines.reserve(static_cast<std::size_t>(height) * (row_bytes + 1U));
    for (std::uint32_t y = 0; y < height; ++y) {
        scanlines.push_back(0U); // filter type 0 (None)
        const std::size_t row_off = static_cast<std::size_t>(y) * stride;
        scanlines.insert(scanlines.end(),
                         rgba.begin() + static_cast<std::ptrdiff_t>(row_off),
                         rgba.begin() + static_cast<std::ptrdiff_t>(row_off + row_bytes));
    }

    std::vector<std::uint8_t> png{0x89U, 0x50U, 0x4eU, 0x47U, 0x0dU, 0x0aU, 0x1aU, 0x0aU};
    std::vector<std::uint8_t> ihdr;
    append_be32(ihdr, width);
    append_be32(ihdr, height);
    ihdr.push_back(8U); // bit depth
    ihdr.push_back(6U); // color type RGBA
    ihdr.push_back(0U); // compression
    ihdr.push_back(0U); // filter
    ihdr.push_back(0U); // interlace
    append_png_chunk(png, "IHDR", ihdr);

    const auto compressed = zlib_store(scanlines);
    append_png_chunk(png, "IDAT", compressed);
    append_png_chunk(png, "IEND", {});

    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (error) *error = "failed to open PNG output file";
        return false;
    }
    out.write(reinterpret_cast<const char*>(png.data()), static_cast<std::streamsize>(png.size()));
    if (!out.good()) {
        if (error) *error = "failed to write PNG output file";
        return false;
    }
    return true;
}

struct HostDisplaySession::Impl {
    bool open_native_window{};
    std::optional<HostFramebuffer> last_fb;
    std::uint32_t frames{};
    DisplayInput input;
#ifdef _WIN32
    HWND hwnd{};
    Win32PresentState win_state{};
#endif

    ~Impl() {
#ifdef _WIN32
        if (hwnd && IsWindow(hwnd)) {
            DestroyWindow(hwnd);
        }
#endif
    }

    void pump_native(std::uint32_t wait_ms) {
#ifdef _WIN32
        if (!hwnd || !IsWindow(hwnd)) return;
        if (wait_ms > 0U && input.events.empty()) {
            (void)MsgWaitForMultipleObjects(0, nullptr, FALSE, wait_ms, QS_ALLINPUT);
        }
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
#else
        (void)wait_ms;
#endif
    }
};

HostDisplaySession::HostDisplaySession(bool open_native_window)
    : impl_(std::make_unique<Impl>()) {
    impl_->open_native_window = open_native_window;
}

HostDisplaySession::~HostDisplaySession() = default;

void HostDisplaySession::inject_event(HostInputEvent event) {
    impl_->input.events.push_back(event);
}

bool HostDisplaySession::inject_client_pointer(HostInputEvent event, std::uint32_t client_width,
                                              std::uint32_t client_height) {
    const auto& fb = impl_->last_fb;
    return fb && impl_->input.pointer(event, client_width, client_height, fb->width, fb->height);
}

void HostDisplaySession::cancel_client_pointer() {
    impl_->input.cancel();
#ifdef _WIN32
    if (impl_->hwnd && GetCapture() == impl_->hwnd) ReleaseCapture();
#endif
}

void HostDisplaySession::present(HostFramebuffer framebuffer) {
    impl_->last_fb = std::move(framebuffer);
    ++impl_->frames;
#ifdef _WIN32
    if (!impl_->open_native_window || !impl_->last_fb) return;
    const auto& fb = *impl_->last_fb;
    impl_->win_state.width = fb.width;
    impl_->win_state.height = fb.height;
    impl_->win_state.input = &impl_->input;
    rgba_to_bgra(fb, impl_->win_state.bgra);

    if (!impl_->hwnd || !IsWindow(impl_->hwnd)) {
        HINSTANCE instance = GetModuleHandleW(nullptr);
        static constexpr wchar_t kClassName[] = L"MacosArmHostDisplayWindow";
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = present_wnd_proc;
        wc.hInstance = instance;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.lpszClassName = kClassName;
        (void)RegisterClassExW(&wc);

        std::wstring title_w = L"mac-os-arm Display";
        if (!fb.title.empty()) {
            const int needed = MultiByteToWideChar(CP_UTF8, 0, fb.title.c_str(), -1, nullptr, 0);
            if (needed > 1) {
                title_w.resize(static_cast<std::size_t>(needed - 1));
                MultiByteToWideChar(CP_UTF8, 0, fb.title.c_str(), -1, title_w.data(), needed);
            }
        }
        RECT rect{0, 0, static_cast<LONG>(fb.width), static_cast<LONG>(fb.height)};
        const DWORD style = WS_OVERLAPPEDWINDOW;
        AdjustWindowRect(&rect, style, FALSE);
        impl_->hwnd = CreateWindowExW(
            0, kClassName, title_w.c_str(), style,
            CW_USEDEFAULT, CW_USEDEFAULT, rect.right - rect.left, rect.bottom - rect.top,
            nullptr, nullptr, instance, &impl_->win_state);
        if (impl_->hwnd) {
            ShowWindow(impl_->hwnd, SW_SHOW);
        }
    }
    if (impl_->hwnd && IsWindow(impl_->hwnd)) {
        InvalidateRect(impl_->hwnd, nullptr, FALSE);
        UpdateWindow(impl_->hwnd);
        impl_->pump_native(0U);
    }
#endif
}

HostInputEvent HostDisplaySession::poll_event(std::uint32_t timeout_ms) {
    impl_->pump_native(0U);
    if (impl_->input.events.empty() && timeout_ms > 0U) {
        impl_->pump_native(timeout_ms);
    }
    if (impl_->input.events.empty()) return {};
    const auto ev = impl_->input.events.front();
    impl_->input.events.pop_front();
    return ev;
}

void HostDisplaySession::hold_open(std::uint32_t duration_ms) {
#ifdef _WIN32
    if (!impl_->open_native_window || !impl_->hwnd || !IsWindow(impl_->hwnd) || impl_->win_state.closed) return;
    if (duration_ms > 0U) {
        SetTimer(impl_->hwnd, 1, duration_ms, nullptr);
    }
    MSG msg{};
    while (!impl_->win_state.closed && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
#else
    (void)duration_ms;
#endif
}

const HostFramebuffer* HostDisplaySession::last_framebuffer() const noexcept {
    return impl_->last_fb ? &*impl_->last_fb : nullptr;
}

std::uint32_t HostDisplaySession::frame_count() const noexcept {
    return impl_->frames;
}

bool present_framebuffer_window(
    const HostFramebuffer& framebuffer,
    std::uint32_t duration_ms,
    std::string* error) {
    if (framebuffer.width == 0U || framebuffer.height == 0U) {
        if (error) *error = "empty framebuffer";
        return false;
    }
#ifdef _WIN32
    const std::uint32_t stride = framebuffer.stride ? framebuffer.stride : framebuffer.width * 4U;
    if (stride < framebuffer.width * 4U ||
        framebuffer.rgba.size() < static_cast<std::size_t>(stride) * framebuffer.height) {
        if (error) *error = "truncated framebuffer";
        return false;
    }
    Win32PresentState state{};
    state.width = framebuffer.width;
    state.height = framebuffer.height;
    state.bgra.resize(static_cast<std::size_t>(state.width) * state.height * 4U);
    for (std::uint32_t y = 0; y < state.height; ++y) {
        for (std::uint32_t x = 0; x < state.width; ++x) {
            const std::size_t src = static_cast<std::size_t>(y) * stride + static_cast<std::size_t>(x) * 4U;
            const std::size_t dst = (static_cast<std::size_t>(y) * state.width + x) * 4U;
            state.bgra[dst + 0U] = framebuffer.rgba[src + 2U]; // B
            state.bgra[dst + 1U] = framebuffer.rgba[src + 1U]; // G
            state.bgra[dst + 2U] = framebuffer.rgba[src + 0U]; // R
            state.bgra[dst + 3U] = framebuffer.rgba[src + 3U]; // A
        }
    }

    HINSTANCE instance = GetModuleHandleW(nullptr);
    static constexpr wchar_t kClassName[] = L"MacosArmHostDisplayWindow";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = present_wnd_proc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.lpszClassName = kClassName;
    (void)RegisterClassExW(&wc);

    std::wstring title_w;
    if (framebuffer.title.empty()) {
        title_w = L"mac-os-arm Display";
    } else {
        const int needed = MultiByteToWideChar(
            CP_UTF8, 0, framebuffer.title.c_str(), -1, nullptr, 0);
        if (needed > 1) {
            title_w.resize(static_cast<std::size_t>(needed - 1));
            MultiByteToWideChar(CP_UTF8, 0, framebuffer.title.c_str(), -1, title_w.data(), needed);
        } else {
            title_w = L"mac-os-arm Display";
        }
    }

    RECT rect{0, 0, static_cast<LONG>(state.width), static_cast<LONG>(state.height)};
    const DWORD style = WS_OVERLAPPEDWINDOW;
    AdjustWindowRect(&rect, style, FALSE);
    HWND hwnd = CreateWindowExW(
        0, kClassName, title_w.c_str(), style,
        CW_USEDEFAULT, CW_USEDEFAULT, rect.right - rect.left, rect.bottom - rect.top,
        nullptr, nullptr, instance, &state);
    if (!hwnd) {
        if (error) *error = "CreateWindowExW failed";
        return false;
    }
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    if (duration_ms > 0U) {
        SetTimer(hwnd, 1, duration_ms, nullptr);
    }
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return true;
#else
    (void)duration_ms;
    if (error) *error = "live display window presentation is only implemented on Win32";
    return false;
#endif
}

} // namespace macosarm
