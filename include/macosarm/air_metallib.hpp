#pragma once

#include "macosarm/msl_translator.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

// Parsed function entry inside an Apple .metallib ("MTLB") container.
struct MetallibFunctionInfo {
    std::string name;
    GpuShaderStage stage{GpuShaderStage::compute};
    std::vector<std::byte> bitcode;
};

struct MetallibArchive {
    std::uint16_t version_major{};
    std::uint16_t version_minor{};
    std::vector<MetallibFunctionInfo> functions;
};

// Parse an Apple .metallib ("MTLB") binary archive, or wrap a standalone
// LLVM/AIR bitcode payload ("BC\xc0\xde" / Darwin bitcode wrapper 0x0b17c0de).
[[nodiscard]] std::optional<MetallibArchive> parse_metallib(std::span<const std::byte> bytes);

// Package one or more AIR/LLVM bitcode shader functions into a spec-compliant
// Apple .metallib ("MTLB") binary archive.
[[nodiscard]] std::vector<std::byte> build_metallib(std::span<const MetallibFunctionInfo> functions);

// Decode an AIR / LLVM bitcode module ("BC\xc0\xde" or Darwin 0x0b17c0de wrapper)
// for a named shader entry point and compile its SSA IR into:
//   1. HLSL Shader Model 5.0 (for hardware D3D11/D3D12 DXBC execution), and
//   2. Portable GpuIrInstruction compute bytecode (for the software reference backend).
[[nodiscard]] std::optional<MslTranslatedShader> translate_air_bitcode(
    std::span<const std::byte> bitcode,
    std::string_view entry_name,
    GpuShaderStage stage);

// Parse a .metallib (or raw AIR/LLVM bitcode) and compile a named function entry.
[[nodiscard]] std::optional<MslTranslatedShader> translate_metallib_shader(
    std::span<const std::byte> metallib_bytes,
    std::string_view entry_name);

} // namespace macosarm
