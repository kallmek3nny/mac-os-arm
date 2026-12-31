#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/host_gpu.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace macosarm {

struct GpuDrawCall {
    GpuPrimitiveType topology{GpuPrimitiveType::triangle};
    std::vector<std::byte> vertex_bytes;
    std::uint32_t vertex_stride{32U};
    std::uint32_t vertex_count{};
    std::vector<std::byte> index_bytes;
    std::uint32_t index_type{}; // 0=none, 1=u16, 2=u32
    std::uint32_t index_count{};
    std::array<float, 16> mvp{
        1, 0, 0, 0,
        0, 1, 0, 0,
        0, 0, 1, 0,
        0, 0, 0, 1,
    };
    bool depth_test{true};
    bool alpha_blend{false};
    std::uint32_t pipeline_id{0U};
    std::vector<std::byte> frag_tex_pixels;
    std::uint32_t frag_tex_width{0U};
    std::uint32_t frag_tex_height{0U};
    std::uint32_t frag_tex_bpr{0U};
    GpuPixelFormat frag_tex_format{GpuPixelFormat::rgba8_unorm};
    bool sampler_linear{true};
    bool sampler_repeat{false};
    std::array<float, 4> frag_tint{1.0f, 1.0f, 1.0f, 1.0f};
};

struct GpuComputeTextureBinding {
    std::vector<std::byte>* pixels{nullptr};
    std::uint32_t width{0U};
    std::uint32_t height{0U};
    std::uint32_t bytes_per_row{0U};
    GpuPixelFormat format{GpuPixelFormat::rgba8_unorm};
    bool writable{false};
};

// Optional hardware GPU execution backend behind HostGpuDevice.
// On Windows this is backed by Direct3D 11 + DXBC (D3DCompile) on the host
// hardware GPU (with WARP fallback). Non-Windows platforms return nullptr and
// seamlessly run on HostGpuDevice's portable software reference path.
class HostGpuHardwareBackend {
public:
    virtual ~HostGpuHardwareBackend() = default;

    [[nodiscard]] virtual std::string device_name() const = 0;
    [[nodiscard]] virtual std::uint64_t dedicated_video_memory() const noexcept = 0;
    [[nodiscard]] virtual bool is_hardware_adapter() const noexcept = 0;

    [[nodiscard]] virtual bool compile_compute_hlsl(
        std::uint32_t kernel_id, std::string_view hlsl_source, std::string_view entry_name) = 0;

    [[nodiscard]] virtual bool compile_render_pipeline(
        std::uint32_t pipeline_id,
        std::string_view vs_hlsl, std::string_view vs_entry,
        std::string_view ps_hlsl, std::string_view ps_entry) = 0;

    [[nodiscard]] virtual bool dispatch_compute(
        std::uint32_t kernel_id,
        std::array<std::vector<std::byte>*, 8> buffers,
        std::span<const std::uint8_t, 8> buffer_strides,
        std::array<GpuComputeTextureBinding, 4> textures,
        std::span<const float, 16> uniforms,
        std::uint32_t grid_x, std::uint32_t grid_y, std::uint32_t grid_z) = 0;

    [[nodiscard]] virtual bool execute_render_pass(
        std::uint32_t width, std::uint32_t height,
        GpuPixelFormat format,
        GpuLoadAction load_action,
        std::array<float, 4> clear_rgba,
        float clear_depth,
        std::span<const GpuDrawCall> draws,
        std::vector<std::byte>& in_out_pixels,
        std::uint32_t bytes_per_row) = 0;
};

// Probe and create a Direct3D 11 hardware GPU backend on Windows (loads
// d3d11.dll, dxgi.dll and d3dcompiler_47.dll dynamically). Returns nullptr if
// unavailable or on non-Windows hosts.
[[nodiscard]] std::unique_ptr<HostGpuHardwareBackend> create_d3d11_gpu_backend();

} // namespace macosarm
