#pragma once

#include "macosarm/host_gpu.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

enum class GpuShaderStage : std::uint32_t {
    compute = 0U,
    vertex = 1U,
    fragment = 2U,
};

struct MslTranslatedShader {
    GpuShaderStage stage{GpuShaderStage::compute};
    std::string entry_name;
    std::string hlsl_source;
    std::string hlsl_entry;
    std::string hlsl_target; // "cs_5_0", "vs_5_0", "ps_5_0"
    std::vector<GpuIrInstruction> portable_compute_ir;
    std::uint32_t bound_buffer_mask{};
    std::uint32_t read_texture_mask{};
    std::uint32_t write_texture_mask{};
    bool uses_uniform_scalar{};
    std::array<std::uint8_t, 8> buffer_strides{}; // bytes per MSL element; zero selects the scalar default
};

// Parse and translate Apple Metal Shading Language (MSL) source for a named
// entry point into:
//   1. HLSL Shader Model 5.0 (for hardware D3D11/D3D12 DXBC compilation), and
//   2. Portable GpuIrInstruction bytecode (for compute shaders on the
//      architecture-neutral software reference backend).
[[nodiscard]] std::optional<MslTranslatedShader> translate_msl_shader(
    std::string_view msl_source,
    std::string_view entry_name,
    GpuShaderStage stage);

} // namespace macosarm
