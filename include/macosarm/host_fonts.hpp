#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace macosarm {

struct HostFontFaceSpec {
    std::string family;
    std::string subfamily;
    std::string postscript_name;
};

struct HostFontSourceGroup {
    std::span<const std::byte> sfnt_bytes;
    std::vector<HostFontFaceSpec> faces;
};

// Repackages one or more TrueType/OpenType SFNT buffers (single-face TTF/OTF
// or TTC face 0) into either a valid single-face SFNT (when 1 total face is
// requested) or a shared-table TrueType Collection ('ttcf', when >= 2 faces
// are requested) with clean OpenType 'name' tables matching each requested
// PostScript / family / subfamily name.
[[nodiscard]] std::optional<std::vector<std::byte>> build_virtual_font_package(
    const std::vector<HostFontSourceGroup>& groups);

// Lazy, host-font-backed virtual sysroot fallback provider for standard macOS
// system font paths under /System/Library/Fonts. Only consulted when a path
// does not already exist on disk in the guest sysroot.
class HostFontBridge {
public:
    HostFontBridge();

    // Returns true if `guest_path` is a virtual system font path that can be
    // synthesized from available host fonts (without reading or synthesizing).
    [[nodiscard]] bool has_virtual_font(std::string_view guest_path) const;

    // Advertised virtual font paths for virtual directory enumeration.
    [[nodiscard]] const std::vector<std::string>& virtual_font_paths() const noexcept {
        return advertised_paths_;
    }

    // Lazily synthesizes (or reads verbatim on macOS hosts) and caches the
    // bytes for `guest_path`. Returns nullptr if unavailable.
    [[nodiscard]] std::shared_ptr<const std::vector<std::byte>> get_virtual_font_bytes(
        std::string_view guest_path) const;

    // Overrides discovered host font paths (primarily for deterministic tests).
    void set_host_font_paths(std::filesystem::path ui_regular,
                             std::filesystem::path ui_bold = {},
                             std::filesystem::path ui_italic = {},
                             std::filesystem::path ui_bold_italic = {},
                             std::filesystem::path mono_regular = {},
                             std::filesystem::path mono_bold = {},
                             std::filesystem::path serif_regular = {},
                             std::filesystem::path serif_bold = {});

private:
    enum class HostSlot : std::uint8_t {
        ui_regular,
        ui_bold,
        ui_italic,
        ui_bold_italic,
        mono_regular,
        mono_bold,
        mono_italic,
        mono_bold_italic,
        serif_regular,
        serif_bold,
        serif_italic,
        serif_bold_italic,
        arial_regular,
        arial_bold,
        arial_italic,
        arial_bold_italic,
    };

    void discover_host_fonts();
    void rebuild_advertised_paths();
    [[nodiscard]] std::shared_ptr<const std::vector<std::byte>> load_host_slot_locked(HostSlot slot) const;
    [[nodiscard]] std::shared_ptr<const std::vector<std::byte>> synthesize_locked(std::string_view guest_path) const;

#if defined(__APPLE__)
    bool allow_macos_verbatim_ = true;
#endif
    std::unordered_map<HostSlot, std::filesystem::path> host_paths_;
    std::vector<std::string> advertised_paths_;
    mutable std::mutex mutex_;
    mutable std::unordered_map<HostSlot, std::shared_ptr<const std::vector<std::byte>>> host_raw_cache_;
    mutable std::unordered_map<std::string, std::shared_ptr<const std::vector<std::byte>>> virtual_file_cache_;
};

} // namespace macosarm
