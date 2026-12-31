#include "macosarm/host_gpu.hpp"

#include "macosarm/air_metallib.hpp"
#include "macosarm/host_gpu_d3d11.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/msl_translator.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

namespace macosarm {
namespace {

constexpr std::uint32_t kGpuOk = 0U;
constexpr std::uint32_t kGpuErrBadArg = 0xe00002c2U;
constexpr std::uint32_t kGpuErrNoMem = 0xe00002bdU;
constexpr std::uint32_t kGpuErrNotFound = 0xe00002f0U;

constexpr std::uint64_t kMaxGpuAllocBytes = 256ULL * 1024ULL * 1024ULL;
constexpr std::uint32_t kMaxTextureDim = 8192U;
constexpr std::uint32_t kMaxComputeThreads = 1024U * 1024U;
constexpr std::uint32_t kMaxComputeSteps = 262144U;

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> b, std::size_t off) noexcept {
    return static_cast<std::uint64_t>(read_u32(b, off)) |
        (static_cast<std::uint64_t>(read_u32(b, off + 4U)) << 32U);
}

[[nodiscard]] float read_f32(std::span<const std::byte> b, std::size_t off) noexcept {
    return std::bit_cast<float>(read_u32(b, off));
}

void write_u32(std::span<std::byte> b, std::size_t off, std::uint32_t v) noexcept {
    if (off + 4U > b.size()) return;
    b[off] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

[[nodiscard]] std::uint64_t round_up_page(std::uint64_t size) noexcept {
    const std::uint64_t mask = GuestAddressSpace::kPageSize - 1U;
    return (size + mask) & ~mask;
}

[[nodiscard]] std::uint32_t bytes_per_pixel(GpuPixelFormat fmt) noexcept {
    switch (fmt) {
    case GpuPixelFormat::rgba8_unorm:
    case GpuPixelFormat::bgra8_unorm:
    case GpuPixelFormat::r32_float:
    case GpuPixelFormat::depth32_float:
        return 4U;
    }
    return 4U;
}

struct BlitRows {
    std::uint64_t address;
    std::uint32_t pitch;
};

[[nodiscard]] bool texture_rows(const GpuTexture& tex, std::uint32_t x, std::uint32_t y,
    std::uint32_t width, std::uint32_t height, BlitRows& rows) noexcept {
    if (!width || !height || x >= tex.width || y >= tex.height || width > tex.width - x || height > tex.height - y) {
        return false;
    }
    rows = {tex.guest_address + static_cast<std::uint64_t>(y) * tex.bytes_per_row + x * bytes_per_pixel(tex.format),
            tex.bytes_per_row};
    return true;
}

// Validate every destination row and snapshot the source before the first
// store. This also defines overlapping views of one IOSurface or texture.
[[nodiscard]] std::uint32_t blit_rows(GuestAddressSpace& memory, BlitRows src, BlitRows dst,
    std::size_t row_bytes, std::uint32_t height) {
    try {
        std::vector<std::byte> pixels(row_bytes * height);
        for (std::uint64_t y = 0; y < height; ++y) {
            if (!memory.probe_write(dst.address + y * dst.pitch, row_bytes) ||
                !memory.read(src.address + y * src.pitch, std::span{pixels}.subspan(y * row_bytes, row_bytes))) {
                return kGpuErrBadArg;
            }
        }
        for (std::uint64_t y = 0; y < height; ++y) {
            if (!memory.write(dst.address + y * dst.pitch, std::span{pixels}.subspan(y * row_bytes, row_bytes))) {
                return kGpuErrBadArg;
            }
        }
        return kGpuOk;
    } catch (const std::bad_alloc&) {
        return kGpuErrNoMem;
    }
}

[[nodiscard]] std::uint8_t float_to_u8(float v) noexcept {
    const float clamped = std::clamp(v, 0.0f, 1.0f);
    return static_cast<std::uint8_t>(std::lround(clamped * 255.0f));
}

void pack_pixel(GpuPixelFormat fmt, float r, float g, float b, float a, std::array<std::byte, 4>& out) noexcept {
    const auto r8 = static_cast<std::byte>(float_to_u8(r));
    const auto g8 = static_cast<std::byte>(float_to_u8(g));
    const auto b8 = static_cast<std::byte>(float_to_u8(b));
    const auto a8 = static_cast<std::byte>(float_to_u8(a));
    if (fmt == GpuPixelFormat::bgra8_unorm) {
        out = {b8, g8, r8, a8};
    } else if (fmt == GpuPixelFormat::r32_float || fmt == GpuPixelFormat::depth32_float) {
        const auto bits = std::bit_cast<std::uint32_t>(r);
        write_u32(out, 0U, bits);
    } else {
        out = {r8, g8, b8, a8};
    }
}

void unpack_pixel(GpuPixelFormat fmt, const std::array<std::byte, 4>& in, float& r, float& g, float& b, float& a) noexcept {
    if (fmt == GpuPixelFormat::bgra8_unorm) {
        b = static_cast<float>(std::to_integer<unsigned char>(in[0])) / 255.0f;
        g = static_cast<float>(std::to_integer<unsigned char>(in[1])) / 255.0f;
        r = static_cast<float>(std::to_integer<unsigned char>(in[2])) / 255.0f;
        a = static_cast<float>(std::to_integer<unsigned char>(in[3])) / 255.0f;
    } else {
        r = static_cast<float>(std::to_integer<unsigned char>(in[0])) / 255.0f;
        g = static_cast<float>(std::to_integer<unsigned char>(in[1])) / 255.0f;
        b = static_cast<float>(std::to_integer<unsigned char>(in[2])) / 255.0f;
        a = static_cast<float>(std::to_integer<unsigned char>(in[3])) / 255.0f;
    }
}

struct ClipVertex {
    float x{}, y{}, z{}, w{1.0f};
    float r{1.0f}, g{1.0f}, b{1.0f}, a{1.0f};
    float u{}, v{};
};

[[nodiscard]] ClipVertex transform_vertex(const ClipVertex& v, const std::array<float, 16>& mvp) noexcept {
    ClipVertex out = v;
    // Column-major 4x4 matrix (Metal / simd_float4x4 convention).
    out.x = mvp[0] * v.x + mvp[4] * v.y + mvp[8] * v.z + mvp[12] * v.w;
    out.y = mvp[1] * v.x + mvp[5] * v.y + mvp[9] * v.z + mvp[13] * v.w;
    out.z = mvp[2] * v.x + mvp[6] * v.y + mvp[10] * v.z + mvp[14] * v.w;
    out.w = mvp[3] * v.x + mvp[7] * v.y + mvp[11] * v.z + mvp[15] * v.w;
    return out;
}

using PortableSample2dFn = void (*)(void* ctx, float u, float v, float& r, float& g, float& b, float& a) noexcept;

void run_portable_float_ir(
    std::span<const GpuIrInstruction> instructions,
    std::span<float* const, 8> bufs,
    std::span<const std::size_t, 8> counts,
    PortableSample2dFn sampler = nullptr,
    void* sampler_ctx = nullptr) noexcept {
    std::array<std::uint32_t, 128> r{};
    std::array<float, 128> f{};
    std::uint32_t steps = 0U;
    std::size_t pc = 0U;
    while (pc < instructions.size() && steps < kMaxComputeSteps) {
        const auto& ins = instructions[pc++];
        ++steps;
        const std::uint8_t d = ins.dst & 127U;
        const std::uint8_t s1 = ins.src1 & 127U;
        const std::uint8_t s2 = ins.src2 & 127U;
        switch (ins.op) {
        case GpuIrOp::nop: break;
        case GpuIrOp::ret: return;
        case GpuIrOp::mov_imm_u32: r[d] = ins.imm; break;
        case GpuIrOp::mov_imm_f32: f[d] = std::bit_cast<float>(ins.imm); break;
        case GpuIrOp::get_tid_x:
        case GpuIrOp::get_tid_y:
        case GpuIrOp::get_tid_z: r[d] = 0U; break;
        case GpuIrOp::get_grid_x: r[d] = 1U; break;
        case GpuIrOp::load_f32: {
            const std::size_t slot = s1 & 7U;
            const std::size_t idx = r[s2];
            if (bufs[slot] != nullptr && idx < counts[slot]) f[d] = bufs[slot][idx];
            break;
        }
        case GpuIrOp::store_f32: {
            const std::size_t slot = d & 7U;
            const std::size_t idx = r[s1];
            if (bufs[slot] != nullptr && idx < counts[slot]) bufs[slot][idx] = f[s2];
            break;
        }
        case GpuIrOp::load_u32: {
            const std::size_t slot = s1 & 7U;
            const std::size_t idx = r[s2];
            if (bufs[slot] != nullptr && idx < counts[slot]) r[d] = std::bit_cast<std::uint32_t>(bufs[slot][idx]);
            break;
        }
        case GpuIrOp::store_u32: {
            const std::size_t slot = d & 7U;
            const std::size_t idx = r[s1];
            if (bufs[slot] != nullptr && idx < counts[slot]) bufs[slot][idx] = std::bit_cast<float>(r[s2]);
            break;
        }
        case GpuIrOp::add_f32: f[d] = f[s1] + f[s2]; break;
        case GpuIrOp::sub_f32: f[d] = f[s1] - f[s2]; break;
        case GpuIrOp::mul_f32: f[d] = f[s1] * f[s2]; break;
        case GpuIrOp::div_f32: f[d] = f[s2] != 0.0f ? (f[s1] / f[s2]) : 0.0f; break;
        case GpuIrOp::fma_f32: f[d] = std::fma(f[s1], f[s2], f[d]); break;
        case GpuIrOp::sqrt_f32: f[d] = f[s1] >= 0.0f ? std::sqrt(f[s1]) : 0.0f; break;
        case GpuIrOp::min_f32: f[d] = std::min(f[s1], f[s2]); break;
        case GpuIrOp::max_f32: f[d] = std::max(f[s1], f[s2]); break;
        case GpuIrOp::add_u32: r[d] = r[s1] + r[s2]; break;
        case GpuIrOp::sub_u32: r[d] = r[s1] - r[s2]; break;
        case GpuIrOp::mul_u32: r[d] = r[s1] * r[s2]; break;
        case GpuIrOp::and_u32: r[d] = r[s1] & r[s2]; break;
        case GpuIrOp::or_u32:  r[d] = r[s1] | r[s2]; break;
        case GpuIrOp::xor_u32: r[d] = r[s1] ^ r[s2]; break;
        case GpuIrOp::shr_u32: r[d] = r[s1] >> (r[s2] & 31U); break;
        case GpuIrOp::shl_u32: r[d] = r[s1] << (r[s2] & 31U); break;
        case GpuIrOp::u32_to_f32: f[d] = static_cast<float>(r[s1]); break;
        case GpuIrOp::f32_to_u32: r[d] = static_cast<std::uint32_t>(std::max(0.0f, f[s1])); break;
        case GpuIrOp::load_uniform_f32: f[d] = 0.0f; break;
        case GpuIrOp::abs_f32: f[d] = std::fabs(f[s1]); break;
        case GpuIrOp::neg_f32: f[d] = -f[s1]; break;
        case GpuIrOp::sin_f32: f[d] = std::sin(f[s1]); break;
        case GpuIrOp::cos_f32: f[d] = std::cos(f[s1]); break;
        case GpuIrOp::floor_f32: f[d] = std::floor(f[s1]); break;
        case GpuIrOp::ceil_f32: f[d] = std::ceil(f[s1]); break;
        case GpuIrOp::cmp_f32: {
            const float a = f[s1], b = f[s2];
            bool res = false;
            switch (ins.imm) {
            case 0U: res = (a == b); break;
            case 1U: res = (a != b); break;
            case 2U: res = (a < b); break;
            case 3U: res = (a <= b); break;
            case 4U: res = (a > b); break;
            case 5U: res = (a >= b); break;
            default: break;
            }
            r[d] = res ? 1U : 0U;
            break;
        }
        case GpuIrOp::select_f32: f[d] = (r[ins.imm & 127U] != 0U) ? f[s1] : f[s2]; break;
        case GpuIrOp::sample_2d_rgba: {
            float sr = 1.0f, sg = 1.0f, sb = 1.0f, sa = 1.0f;
            if (sampler != nullptr) sampler(sampler_ctx, f[s1], f[s2], sr, sg, sb, sa);
            if (d <= 124U) {
                f[d + 0U] = sr;
                f[d + 1U] = sg;
                f[d + 2U] = sb;
                f[d + 3U] = sa;
            }
            break;
        }
        case GpuIrOp::exp2_f32: f[d] = std::exp2(f[s1]); break;
        case GpuIrOp::log2_f32: f[d] = f[s1] > 0.0f ? std::log2(f[s1]) : 0.0f; break;
        case GpuIrOp::pow_f32: f[d] = std::pow(f[s1], f[s2]); break;
        case GpuIrOp::fract_f32: f[d] = f[s1] - std::floor(f[s1]); break;
        case GpuIrOp::rsqrt_f32: f[d] = f[s1] > 0.0f ? (1.0f / std::sqrt(f[s1])) : 0.0f; break;
        case GpuIrOp::mov_u32: r[d] = r[s1]; break;
        case GpuIrOp::mov_f32: f[d] = f[s1]; break;
        case GpuIrOp::cmp_u32: {
            const std::uint32_t a = r[s1], b = r[s2];
            bool res = false;
            switch (ins.imm) {
            case 0U: res = (a == b); break;
            case 1U: res = (a != b); break;
            case 2U: res = (a < b); break;
            case 3U: res = (a <= b); break;
            case 4U: res = (a > b); break;
            case 5U: res = (a >= b); break;
            default: break;
            }
            r[d] = res ? 1U : 0U;
            break;
        }
        case GpuIrOp::cmp_i32: {
            const auto a = static_cast<std::int32_t>(r[s1]);
            const auto b = static_cast<std::int32_t>(r[s2]);
            bool res = false;
            switch (ins.imm) {
            case 0U: res = (a == b); break;
            case 1U: res = (a != b); break;
            case 2U: res = (a < b); break;
            case 3U: res = (a <= b); break;
            case 4U: res = (a > b); break;
            case 5U: res = (a >= b); break;
            default: break;
            }
            r[d] = res ? 1U : 0U;
            break;
        }
        case GpuIrOp::select_u32: r[d] = (r[ins.imm & 127U] != 0U) ? r[s1] : r[s2]; break;
        case GpuIrOp::jmp: pc = ins.imm; break;
        case GpuIrOp::jmp_if_nz:
            if (r[s1] != 0U) pc = ins.imm;
            break;
        case GpuIrOp::tex_read_2d:
            if (d <= 124U) { f[d] = 0.0f; f[d + 1U] = 0.0f; f[d + 2U] = 0.0f; f[d + 3U] = 1.0f; }
            break;
        case GpuIrOp::tex_write_2d:
            break;
        case GpuIrOp::get_grid_y:
        case GpuIrOp::get_grid_z: r[d] = 1U; break;
        case GpuIrOp::div_u32: r[d] = r[s2] != 0U ? (r[s1] / r[s2]) : 0U; break;
        case GpuIrOp::mod_u32: r[d] = r[s2] != 0U ? (r[s1] % r[s2]) : 0U; break;
        case GpuIrOp::jmp_if_z:
            if (r[s1] == 0U) pc = ins.imm;
            break;
        case GpuIrOp::load_uniform_u32: r[d] = 0U; break;
        case GpuIrOp::i32_to_f32: f[d] = static_cast<float>(static_cast<std::int32_t>(r[s1])); break;
        case GpuIrOp::f32_to_i32: r[d] = static_cast<std::uint32_t>(static_cast<std::int32_t>(f[s1])); break;
        }
    }
}

[[nodiscard]] float edge_fn(float ax, float ay, float bx, float by, float cx, float cy) noexcept {
    return (cx - ax) * (by - ay) - (cy - ay) * (bx - ax);
}

} // namespace

HostGpuDevice::HostGpuDevice(HostFramebufferCallback on_present, bool enable_hardware)
    : on_present_(std::move(on_present)) {
    if (enable_hardware) {
        hw_backend_ = create_d3d11_gpu_backend();
    }
}

HostGpuDevice::~HostGpuDevice() = default;

std::string HostGpuDevice::device_name() const {
    return hw_backend_ ? hw_backend_->device_name() : "mac-os-arm Virtual GPU";
}

std::uint64_t HostGpuDevice::recommended_working_set_size() const noexcept {
    return hw_backend_ ? hw_backend_->dedicated_video_memory() : kMaxGpuAllocBytes;
}

bool HostGpuDevice::is_hardware_accelerated() const noexcept {
    return hw_backend_ != nullptr && hw_backend_->is_hardware_adapter();
}

std::uint32_t HostGpuDevice::create_buffer(
    GuestAddressSpace& memory, std::uint64_t length, std::uint64_t& out_guest_address) {
    out_guest_address = 0U;
    if (length == 0U || length > kMaxGpuAllocBytes) return kGpuErrBadArg;
    const std::uint64_t mapped_size = round_up_page(length);
    const auto base = memory.find_free_range(MachContext::kVmAnywhereBase, mapped_size);
    if (!base) return kGpuErrNoMem;
    if (!memory.map(*base, mapped_size,
                    Protection::read | Protection::write,
                    Protection::read | Protection::write)) {
        return kGpuErrNoMem;
    }
    const std::uint32_t id = next_buffer_id_++;
    buffers_[id] = GpuBuffer{id, *base, length, mapped_size, true};
    out_guest_address = *base;
    return id;
}

std::uint32_t HostGpuDevice::destroy_buffer(GuestAddressSpace& memory, std::uint32_t buffer_id) {
    const auto it = buffers_.find(buffer_id);
    if (it == buffers_.end()) return kGpuErrNotFound;
    if (it->second.owns_mapping && it->second.guest_address != 0U) {
        (void)memory.unmap(it->second.guest_address, it->second.mapped_size);
    }
    buffers_.erase(it);
    return kGpuOk;
}

std::uint32_t HostGpuDevice::create_texture(
    GuestAddressSpace& memory,
    std::uint32_t width, std::uint32_t height, GpuPixelFormat format,
    std::uint32_t iosurface_id, std::uint64_t existing_guest_va,
    std::uint32_t existing_bpr, std::uint64_t existing_alloc_size,
    std::uint64_t& out_guest_address, std::uint32_t& out_bpr) {
    out_guest_address = 0U;
    out_bpr = 0U;
    if (width == 0U || height == 0U || width > kMaxTextureDim || height > kMaxTextureDim) {
        return 0U;
    }
    GpuTexture tex{};
    tex.id = next_texture_id_++;
    tex.width = width;
    tex.height = height;
    tex.format = format;
    tex.iosurface_id = iosurface_id;

    if (existing_guest_va || existing_bpr || existing_alloc_size || iosurface_id) {
        const auto extent = static_cast<std::uint64_t>(existing_bpr) * height;
        if (!existing_guest_va || existing_bpr < width * bytes_per_pixel(format) || extent > existing_alloc_size ||
            extent > kMaxGpuAllocBytes || !memory.probe_mapped(existing_guest_va, extent)) return 0;
        tex.guest_address = existing_guest_va;
        tex.bytes_per_row = existing_bpr;
        tex.alloc_size = existing_alloc_size;
        tex.owns_mapping = false;
    } else {
        const std::uint64_t raw_bpr = static_cast<std::uint64_t>(width) * bytes_per_pixel(format);
        const std::uint64_t aligned_bpr = (raw_bpr + 15U) & ~std::uint64_t{15U};
        const std::uint64_t total = aligned_bpr * height;
        if (total == 0U || total > kMaxGpuAllocBytes) return 0U;
        const std::uint64_t mapped_size = round_up_page(total);
        const auto base = memory.find_free_range(MachContext::kVmAnywhereBase, mapped_size);
        if (!base) return 0U;
        if (!memory.map(*base, mapped_size,
                        Protection::read | Protection::write,
                        Protection::read | Protection::write)) {
            return 0U;
        }
        tex.guest_address = *base;
        tex.bytes_per_row = static_cast<std::uint32_t>(aligned_bpr);
        tex.alloc_size = mapped_size;
        tex.owns_mapping = true;
    }
    out_guest_address = tex.guest_address;
    out_bpr = tex.bytes_per_row;
    const std::uint32_t id = tex.id;
    textures_[id] = tex;
    return id;
}

std::uint32_t HostGpuDevice::destroy_texture(GuestAddressSpace& memory, std::uint32_t texture_id) {
    const auto it = textures_.find(texture_id);
    if (it == textures_.end()) return kGpuErrNotFound;
    if (it->second.owns_mapping && it->second.guest_address != 0U) {
        (void)memory.unmap(it->second.guest_address, it->second.alloc_size);
    }
    textures_.erase(it);
    return kGpuOk;
}

std::uint32_t HostGpuDevice::create_compute_kernel(std::span<const GpuIrInstruction> instructions) {
    if (instructions.empty() || instructions.size() > 1024U) return 0U;
    const std::uint32_t id = next_kernel_id_++;
    kernels_[id] = GpuComputeKernel{id, {instructions.begin(), instructions.end()}, false, 0U, {}, {}};
    return id;
}

std::uint32_t HostGpuDevice::compile_msl_shader(
    std::string_view msl_source, std::string_view entry_name, std::uint32_t stage) {
    const auto translated = translate_msl_shader(msl_source, entry_name, static_cast<GpuShaderStage>(stage));
    if (!translated) return 0U;
    const std::uint32_t id = next_kernel_id_++;
    bool hw_ok = false;
    if (translated->stage == GpuShaderStage::compute && hw_backend_ && !translated->hlsl_source.empty()) {
        hw_ok = hw_backend_->compile_compute_hlsl(id, translated->hlsl_source, translated->hlsl_entry);
    }
    if (translated->stage == GpuShaderStage::compute && !hw_ok && translated->portable_compute_ir.empty()) {
        return 0U;
    }
    kernels_[id] = GpuComputeKernel{
        id, translated->portable_compute_ir, hw_ok, stage, translated->hlsl_source, translated->hlsl_entry,
        translated->read_texture_mask, translated->write_texture_mask, translated->buffer_strides};
    return id;
}

std::uint32_t HostGpuDevice::compile_metallib_shader(
    std::span<const std::byte> metallib_bytes, std::string_view entry_name) {
    const auto translated = translate_metallib_shader(metallib_bytes, entry_name);
    if (!translated) return 0U;
    const std::uint32_t id = next_kernel_id_++;
    bool hw_ok = false;
    if (translated->stage == GpuShaderStage::compute && hw_backend_ && !translated->hlsl_source.empty()) {
        hw_ok = hw_backend_->compile_compute_hlsl(id, translated->hlsl_source, translated->hlsl_entry);
    }
    if (translated->stage == GpuShaderStage::compute && !hw_ok && translated->portable_compute_ir.empty()) {
        return 0U;
    }
    kernels_[id] = GpuComputeKernel{
        id, translated->portable_compute_ir, hw_ok,
        static_cast<std::uint32_t>(translated->stage), translated->hlsl_source, translated->hlsl_entry,
        translated->read_texture_mask, translated->write_texture_mask};
    return id;
}

std::uint32_t HostGpuDevice::create_render_pipeline(
    std::uint32_t vs_shader_id, std::uint32_t ps_shader_id, std::uint32_t flags) {
    const auto vit = kernels_.find(vs_shader_id);
    const auto pit = kernels_.find(ps_shader_id);
    if (vit == kernels_.end() || pit == kernels_.end()) return 0U;
    const std::uint32_t id = next_pipeline_id_++;
    bool hw_ok = false;
    if (hw_backend_ && !vit->second.hlsl_source.empty() && !pit->second.hlsl_source.empty()) {
        hw_ok = hw_backend_->compile_render_pipeline(
            id, vit->second.hlsl_source, vit->second.hlsl_entry,
            pit->second.hlsl_source, pit->second.hlsl_entry);
    }
    render_pipelines_[id] = GpuRenderPipeline{id, vs_shader_id, ps_shader_id, flags, hw_ok};
    return id;
}

const GpuBuffer* HostGpuDevice::find_buffer(std::uint32_t id) const noexcept {
    const auto it = buffers_.find(id);
    return it != buffers_.end() ? &it->second : nullptr;
}

const GpuTexture* HostGpuDevice::find_texture(std::uint32_t id) const noexcept {
    const auto it = textures_.find(id);
    return it != textures_.end() ? &it->second : nullptr;
}

std::uint32_t HostGpuDevice::execute_compute(
    GuestAddressSpace& memory,
    const GpuComputeKernel& kernel,
    std::span<const std::uint32_t, 8> buffer_ids,
    std::span<const std::uint64_t, 8> buffer_offsets,
    std::span<const std::uint32_t, 4> texture_ids,
    std::span<const float, 16> uniforms,
    std::uint32_t grid_x, std::uint32_t grid_y, std::uint32_t grid_z) {
    if (grid_x == 0U || grid_y == 0U || grid_z == 0U) return kGpuOk;
    if (grid_x > kMaxComputeThreads / grid_y / grid_z) return kGpuErrBadArg;

    // Bindings may refer to different offsets within the same MTLBuffer.
    // Stage each distinct buffer once so overlapping views observe each other.
    std::array<const GpuBuffer*, 8> bound{};
    std::array<std::vector<std::byte>, 8> host_bufs{};
    std::array<std::span<std::byte>, 8> views{};
    std::array<std::size_t, 8> owner{};
    std::array<std::uint64_t, 8> first{};
    std::array<bool, 8> dirty{};
    bool aliases = false;
    for (std::size_t i = 0U; i < 8U; ++i) {
        if (buffer_ids[i] == 0U) {
            if (buffer_offsets[i]) return kGpuErrBadArg;
            continue;
        }
        bound[i] = find_buffer(buffer_ids[i]);
        if (!bound[i]) return kGpuErrNotFound;
        const auto stride = kernel.buffer_strides[i];
        const auto alignment = stride == 8 || stride == 16 ? stride : 4U;
        if (buffer_offsets[i] >= bound[i]->length || buffer_offsets[i] % alignment) return kGpuErrBadArg;
        owner[i] = i;
        first[i] = buffer_offsets[i];
        for (std::size_t j = 0; j < i; ++j) {
            if (bound[i] != bound[j]) continue;
            owner[i] = j;
            first[j] = std::min(first[j], buffer_offsets[i]);
            aliases = true;
            break;
        }
    }
    for (std::size_t i = 0; i < bound.size(); ++i) {
        if (!bound[i]) continue;
        const auto root = owner[i];
        if (root == i) {
            host_bufs[i].resize(static_cast<std::size_t>(bound[i]->length - first[i]));
            if (!memory.read(bound[i]->guest_address + first[i], host_bufs[i])) return kGpuErrBadArg;
        }
        auto view = std::span{host_bufs[root]}.subspan(static_cast<std::size_t>(buffer_offsets[i] - first[root]));
        const auto stride = kernel.buffer_strides[i];
        if (stride) view = view.first(view.size() / stride * stride);
        views[i] = view;
    }

    // Cache bound 2D compute textures (read-only SRV or writable UAV).
    std::array<const GpuTexture*, 4> bound_texs{};
    std::array<std::vector<std::byte>, 4> host_texs{};
    std::array<bool, 4> dirty_tex{};
    for (std::size_t i = 0U; i < 4U; ++i) {
        if (texture_ids[i] == 0U) continue;
        bound_texs[i] = find_texture(texture_ids[i]);
        if (!bound_texs[i]) return kGpuErrNotFound;
        const std::size_t total_bytes =
            static_cast<std::size_t>(bound_texs[i]->bytes_per_row) * bound_texs[i]->height;
        host_texs[i].resize(total_bytes);
        if (!memory.read(bound_texs[i]->guest_address, host_texs[i])) return kGpuErrBadArg;
    }

    // Prefer real hardware GPU execution (D3D11 compute shader on host GPU) when compiled.
    // D3D11 creates one UAV per slot. Aliases require shared storage, which
    // the portable path provides even when the two element strides differ.
    if (hw_backend_ && kernel.has_hw_shader && !aliases) {
        std::array<std::vector<std::byte>*, 8> ptrs{};
        for (std::size_t i = 0U; i < 8U; ++i) {
            if (bound[i]) ptrs[i] = &host_bufs[i];
        }
        std::array<GpuComputeTextureBinding, 4> tex_binds{};
        for (std::size_t i = 0U; i < 4U; ++i) {
            if (!bound_texs[i]) continue;
            tex_binds[i].pixels = &host_texs[i];
            tex_binds[i].width = bound_texs[i]->width;
            tex_binds[i].height = bound_texs[i]->height;
            tex_binds[i].bytes_per_row = bound_texs[i]->bytes_per_row;
            tex_binds[i].format = bound_texs[i]->format;
            tex_binds[i].writable = ((kernel.write_texture_mask & (1U << i)) != 0U);
        }
        if (hw_backend_->dispatch_compute(kernel.id, ptrs, kernel.buffer_strides, tex_binds, uniforms, grid_x, grid_y, grid_z)) {
            for (std::size_t i = 0U; i < 8U; ++i) {
                if (bound[i] && !memory.write(bound[i]->guest_address + first[i], host_bufs[i])) return kGpuErrBadArg;
            }
            for (std::size_t i = 0U; i < 4U; ++i) {
                if (bound_texs[i] && tex_binds[i].writable &&
                    !memory.write(bound_texs[i]->guest_address, host_texs[i])) {
                    return kGpuErrBadArg;
                }
            }
            return kGpuOk;
        }
    }
    if (kernel.instructions.empty()) return kGpuErrBadArg;

    for (std::uint32_t tz = 0U; tz < grid_z; ++tz) {
        for (std::uint32_t ty = 0U; ty < grid_y; ++ty) {
            for (std::uint32_t tx = 0U; tx < grid_x; ++tx) {
                std::array<std::uint32_t, 128> r{};
                std::array<float, 128> f{};
                std::uint32_t steps = 0U;
                std::size_t pc = 0U;
                while (pc < kernel.instructions.size() && steps < kMaxComputeSteps) {
                    const auto& ins = kernel.instructions[pc++];
                    ++steps;
                    const std::uint8_t d = ins.dst & 127U;
                    const std::uint8_t s1 = ins.src1 & 127U;
                    const std::uint8_t s2 = ins.src2 & 127U;
                    switch (ins.op) {
                    case GpuIrOp::nop: break;
                    case GpuIrOp::ret: pc = kernel.instructions.size(); break;
                    case GpuIrOp::mov_imm_u32: r[d] = ins.imm; break;
                    case GpuIrOp::mov_imm_f32: f[d] = std::bit_cast<float>(ins.imm); break;
                    case GpuIrOp::get_tid_x: r[d] = tx; break;
                    case GpuIrOp::get_tid_y: r[d] = ty; break;
                    case GpuIrOp::get_tid_z: r[d] = tz; break;
                    case GpuIrOp::get_grid_x: r[d] = grid_x; break;
                    case GpuIrOp::load_f32: {
                        const std::size_t slot = s1 & 7U;
                        const std::size_t byte_off = static_cast<std::size_t>(r[s2]) * 4U;
                        f[d] = read_f32(views[slot], byte_off);
                        break;
                    }
                    case GpuIrOp::store_f32: {
                        const std::size_t slot = d & 7U;
                        const std::size_t byte_off = static_cast<std::size_t>(r[s1]) * 4U;
                        if (byte_off + 4U <= views[slot].size()) {
                            write_u32(views[slot], byte_off, std::bit_cast<std::uint32_t>(f[s2]));
                            dirty[owner[slot]] = true;
                        }
                        break;
                    }
                    case GpuIrOp::load_u32: {
                        const std::size_t slot = s1 & 7U;
                        const std::size_t byte_off = static_cast<std::size_t>(r[s2]) * 4U;
                        r[d] = read_u32(views[slot], byte_off);
                        break;
                    }
                    case GpuIrOp::store_u32: {
                        const std::size_t slot = d & 7U;
                        const std::size_t byte_off = static_cast<std::size_t>(r[s1]) * 4U;
                        if (byte_off + 4U <= views[slot].size()) {
                            write_u32(views[slot], byte_off, r[s2]);
                            dirty[owner[slot]] = true;
                        }
                        break;
                    }
                    case GpuIrOp::add_f32: f[d] = f[s1] + f[s2]; break;
                    case GpuIrOp::sub_f32: f[d] = f[s1] - f[s2]; break;
                    case GpuIrOp::mul_f32: f[d] = f[s1] * f[s2]; break;
                    case GpuIrOp::div_f32: f[d] = f[s2] != 0.0f ? (f[s1] / f[s2]) : 0.0f; break;
                    case GpuIrOp::fma_f32: f[d] = std::fma(f[s1], f[s2], f[d]); break;
                    case GpuIrOp::sqrt_f32: f[d] = f[s1] >= 0.0f ? std::sqrt(f[s1]) : 0.0f; break;
                    case GpuIrOp::min_f32: f[d] = std::min(f[s1], f[s2]); break;
                    case GpuIrOp::max_f32: f[d] = std::max(f[s1], f[s2]); break;
                    case GpuIrOp::add_u32: r[d] = r[s1] + r[s2]; break;
                    case GpuIrOp::sub_u32: r[d] = r[s1] - r[s2]; break;
                    case GpuIrOp::mul_u32: r[d] = r[s1] * r[s2]; break;
                    case GpuIrOp::and_u32: r[d] = r[s1] & r[s2]; break;
                    case GpuIrOp::or_u32:  r[d] = r[s1] | r[s2]; break;
                    case GpuIrOp::xor_u32: r[d] = r[s1] ^ r[s2]; break;
                    case GpuIrOp::shr_u32: r[d] = r[s1] >> (r[s2] & 31U); break;
                    case GpuIrOp::shl_u32: r[d] = r[s1] << (r[s2] & 31U); break;
                    case GpuIrOp::u32_to_f32: f[d] = static_cast<float>(r[s1]); break;
                    case GpuIrOp::f32_to_u32: r[d] = static_cast<std::uint32_t>(std::max(0.0f, f[s1])); break;
                    case GpuIrOp::load_uniform_f32: f[d] = uniforms[ins.imm & 15U]; break;
                    case GpuIrOp::abs_f32: f[d] = std::fabs(f[s1]); break;
                    case GpuIrOp::neg_f32: f[d] = -f[s1]; break;
                    case GpuIrOp::sin_f32: f[d] = std::sin(f[s1]); break;
                    case GpuIrOp::cos_f32: f[d] = std::cos(f[s1]); break;
                    case GpuIrOp::floor_f32: f[d] = std::floor(f[s1]); break;
                    case GpuIrOp::ceil_f32: f[d] = std::ceil(f[s1]); break;
                    case GpuIrOp::cmp_f32: {
                        const float a = f[s1], b = f[s2];
                        bool res = false;
                        switch (ins.imm) {
                        case 0U: res = (a == b); break;
                        case 1U: res = (a != b); break;
                        case 2U: res = (a < b); break;
                        case 3U: res = (a <= b); break;
                        case 4U: res = (a > b); break;
                        case 5U: res = (a >= b); break;
                        default: break;
                        }
                        r[d] = res ? 1U : 0U;
                        break;
                    }
                    case GpuIrOp::select_f32: f[d] = (r[ins.imm & 127U] != 0U) ? f[s1] : f[s2]; break;
                    case GpuIrOp::sample_2d_rgba:
                        if (d <= 124U) { f[d] = 1.0f; f[d + 1U] = 1.0f; f[d + 2U] = 1.0f; f[d + 3U] = 1.0f; }
                        break;
                    case GpuIrOp::exp2_f32: f[d] = std::exp2(f[s1]); break;
                    case GpuIrOp::log2_f32: f[d] = f[s1] > 0.0f ? std::log2(f[s1]) : 0.0f; break;
                    case GpuIrOp::pow_f32: f[d] = std::pow(f[s1], f[s2]); break;
                    case GpuIrOp::fract_f32: f[d] = f[s1] - std::floor(f[s1]); break;
                    case GpuIrOp::rsqrt_f32: f[d] = f[s1] > 0.0f ? (1.0f / std::sqrt(f[s1])) : 0.0f; break;
                    case GpuIrOp::mov_u32: r[d] = r[s1]; break;
                    case GpuIrOp::mov_f32: f[d] = f[s1]; break;
                    case GpuIrOp::cmp_u32: {
                        const std::uint32_t a = r[s1], b = r[s2];
                        bool res = false;
                        switch (ins.imm) {
                        case 0U: res = (a == b); break;
                        case 1U: res = (a != b); break;
                        case 2U: res = (a < b); break;
                        case 3U: res = (a <= b); break;
                        case 4U: res = (a > b); break;
                        case 5U: res = (a >= b); break;
                        default: break;
                        }
                        r[d] = res ? 1U : 0U;
                        break;
                    }
                    case GpuIrOp::cmp_i32: {
                        const auto a = static_cast<std::int32_t>(r[s1]);
                        const auto b = static_cast<std::int32_t>(r[s2]);
                        bool res = false;
                        switch (ins.imm) {
                        case 0U: res = (a == b); break;
                        case 1U: res = (a != b); break;
                        case 2U: res = (a < b); break;
                        case 3U: res = (a <= b); break;
                        case 4U: res = (a > b); break;
                        case 5U: res = (a >= b); break;
                        default: break;
                        }
                        r[d] = res ? 1U : 0U;
                        break;
                    }
                    case GpuIrOp::select_u32: r[d] = (r[ins.imm & 127U] != 0U) ? r[s1] : r[s2]; break;
                    case GpuIrOp::jmp: pc = ins.imm; break;
                    case GpuIrOp::jmp_if_nz:
                        if (r[s1] != 0U) pc = ins.imm;
                        break;
                    case GpuIrOp::tex_read_2d: {
                        const std::size_t slot = ins.imm & 3U;
                        float sr = 0.0f, sg = 0.0f, sb = 0.0f, sa = 1.0f;
                        if (bound_texs[slot] && bound_texs[slot]->width > 0U && bound_texs[slot]->height > 0U) {
                            const std::uint32_t tx_i = std::min<std::uint32_t>(r[s1], bound_texs[slot]->width - 1U);
                            const std::uint32_t ty_i = std::min<std::uint32_t>(r[s2], bound_texs[slot]->height - 1U);
                            const std::size_t poff = static_cast<std::size_t>(ty_i) * bound_texs[slot]->bytes_per_row +
                                static_cast<std::size_t>(tx_i) * 4U;
                            if (poff + 4U <= host_texs[slot].size()) {
                                const auto b0 = static_cast<float>(std::to_integer<unsigned>(host_texs[slot][poff + 0U])) / 255.0f;
                                const auto b1 = static_cast<float>(std::to_integer<unsigned>(host_texs[slot][poff + 1U])) / 255.0f;
                                const auto b2 = static_cast<float>(std::to_integer<unsigned>(host_texs[slot][poff + 2U])) / 255.0f;
                                const auto b3 = static_cast<float>(std::to_integer<unsigned>(host_texs[slot][poff + 3U])) / 255.0f;
                                if (bound_texs[slot]->format == GpuPixelFormat::bgra8_unorm) {
                                    sr = b2; sg = b1; sb = b0; sa = b3;
                                } else {
                                    sr = b0; sg = b1; sb = b2; sa = b3;
                                }
                            }
                        }
                        if (d <= 124U) { f[d + 0U] = sr; f[d + 1U] = sg; f[d + 2U] = sb; f[d + 3U] = sa; }
                        break;
                    }
                    case GpuIrOp::tex_write_2d: {
                        const std::size_t slot = ins.imm & 3U;
                        if (bound_texs[slot] && s2 <= 124U) {
                            const std::uint32_t tx_i = r[d];
                            const std::uint32_t ty_i = r[s1];
                            if (tx_i < bound_texs[slot]->width && ty_i < bound_texs[slot]->height) {
                                const std::size_t poff = static_cast<std::size_t>(ty_i) * bound_texs[slot]->bytes_per_row +
                                    static_cast<std::size_t>(tx_i) * 4U;
                                if (poff + 4U <= host_texs[slot].size()) {
                                    std::array<std::byte, 4> px{};
                                    pack_pixel(bound_texs[slot]->format, f[s2], f[s2 + 1U], f[s2 + 2U], f[s2 + 3U], px);
                                    std::copy(px.begin(), px.end(), host_texs[slot].begin() + static_cast<std::ptrdiff_t>(poff));
                                    dirty_tex[slot] = true;
                                }
                            }
                        }
                        break;
                    }
                    case GpuIrOp::get_grid_y: r[d] = grid_y; break;
                    case GpuIrOp::get_grid_z: r[d] = grid_z; break;
                    case GpuIrOp::div_u32: r[d] = r[s2] != 0U ? (r[s1] / r[s2]) : 0U; break;
                    case GpuIrOp::mod_u32: r[d] = r[s2] != 0U ? (r[s1] % r[s2]) : 0U; break;
                    case GpuIrOp::jmp_if_z:
                        if (r[s1] == 0U) pc = ins.imm;
                        break;
                    case GpuIrOp::load_uniform_u32:
                        r[d] = std::bit_cast<std::uint32_t>(uniforms[ins.imm & 15U]);
                        break;
                    case GpuIrOp::i32_to_f32:
                        f[d] = static_cast<float>(static_cast<std::int32_t>(r[s1]));
                        break;
                    case GpuIrOp::f32_to_i32:
                        r[d] = static_cast<std::uint32_t>(static_cast<std::int32_t>(f[s1]));
                        break;
                    }
                }
            }
        }
    }

    for (std::size_t i = 0U; i < 8U; ++i) {
        if (dirty[i] && bound[i]) {
            if (!memory.write(bound[i]->guest_address + first[i], host_bufs[i])) return kGpuErrBadArg;
        }
    }
    for (std::size_t i = 0U; i < 4U; ++i) {
        if (dirty_tex[i] && bound_texs[i]) {
            if (!memory.write(bound_texs[i]->guest_address, host_texs[i])) return kGpuErrBadArg;
        }
    }
    return kGpuOk;
}

std::uint32_t HostGpuDevice::execute_draw_triangles(
    GuestAddressSpace& memory,
    GpuRenderPassState& pass,
    GpuPrimitiveType topology,
    std::uint32_t vertex_buffer_id,
    std::uint32_t vertex_stride,
    std::uint32_t vertex_offset,
    std::uint32_t vertex_count,
    std::uint32_t index_buffer_id,
    std::uint32_t index_type,
    std::uint32_t index_offset,
    std::uint32_t index_count,
    std::uint32_t uniform_buffer_id,
    std::uint32_t flags) {
    if (!pass.active) return kGpuErrBadArg;
    const auto* color_tex = find_texture(pass.color_texture_id);
    const auto* vbuf = find_buffer(vertex_buffer_id);
    if (!color_tex || !vbuf) return kGpuErrNotFound;
    if (vertex_stride < 32U) vertex_stride = 32U; // pos4 (16B) + color4 (16B)

    // Load optional 4x4 MVP matrix from uniform buffer (defaults to identity).
    std::array<float, 16> mvp{
        1, 0, 0, 0,
        0, 1, 0, 0,
        0, 0, 1, 0,
        0, 0, 0, 1,
    };
    if (uniform_buffer_id != 0U) {
        if (const auto* ubuf = find_buffer(uniform_buffer_id); ubuf && ubuf->length >= 64U) {
            std::array<std::byte, 64> raw{};
            if (memory.read(ubuf->guest_address, raw)) {
                for (std::size_t i = 0U; i < 16U; ++i) mvp[i] = read_f32(raw, i * 4U);
            }
        }
    }

    // Resolve optional portable AIR vertex / fragment IR from active render pipeline.
    const std::vector<GpuIrInstruction>* vs_ir = nullptr;
    const std::vector<GpuIrInstruction>* ps_ir = nullptr;
    if (pass.frag_pipeline_id != 0U) {
        if (const auto pit = render_pipelines_.find(pass.frag_pipeline_id); pit != render_pipelines_.end()) {
            if (const auto vit = kernels_.find(pit->second.vs_shader_id);
                vit != kernels_.end() && vit->second.stage == 1U && !vit->second.instructions.empty()) {
                vs_ir = &vit->second.instructions;
            }
            if (const auto fit = kernels_.find(pit->second.ps_shader_id);
                fit != kernels_.end() && fit->second.stage == 2U && !fit->second.instructions.empty()) {
                ps_ir = &fit->second.instructions;
            }
        }
    }

    // Read vertex buffer.
    std::vector<std::byte> vb_bytes(static_cast<std::size_t>(vbuf->length));
    if (!memory.read(vbuf->guest_address, vb_bytes)) return kGpuErrBadArg;

    const auto fetch_vertex = [&](std::uint32_t idx) -> ClipVertex {
        const std::size_t off = static_cast<std::size_t>(vertex_offset) + static_cast<std::size_t>(idx) * vertex_stride;
        ClipVertex v{};
        if (off + 32U <= vb_bytes.size()) {
            v.x = read_f32(vb_bytes, off + 0U);
            v.y = read_f32(vb_bytes, off + 4U);
            v.z = read_f32(vb_bytes, off + 8U);
            v.w = read_f32(vb_bytes, off + 12U);
            v.r = read_f32(vb_bytes, off + 16U);
            v.g = read_f32(vb_bytes, off + 20U);
            v.b = read_f32(vb_bytes, off + 24U);
            v.a = read_f32(vb_bytes, off + 28U);
            if (vertex_stride >= 40U && off + 40U <= vb_bytes.size()) {
                v.u = read_f32(vb_bytes, off + 32U);
                v.v = read_f32(vb_bytes, off + 36U);
            }
        }
        if (vs_ir != nullptr) {
            std::array<float, 4> in_pos{v.x, v.y, v.z, v.w};
            std::array<float, 4> in_col{v.r, v.g, v.b, v.a};
            std::array<float, 2> in_uv{v.u, v.v};
            std::array<float, 4> out_pos = in_pos;
            std::array<float, 4> out_col = in_col;
            std::array<float, 2> out_uv = in_uv;
            std::array<float*, 8> ptrs{
                in_pos.data(), in_col.data(), in_uv.data(), mvp.data(),
                out_pos.data(), out_col.data(), out_uv.data(), nullptr};
            constexpr std::array<std::size_t, 8> lens{4U, 4U, 2U, 16U, 4U, 4U, 2U, 0U};
            run_portable_float_ir(*vs_ir, ptrs, lens);
            return ClipVertex{
                out_pos[0], out_pos[1], out_pos[2], out_pos[3],
                out_col[0], out_col[1], out_col[2], out_col[3],
                out_uv[0], out_uv[1]};
        }
        return transform_vertex(v, mvp);
    };

    // Resolve triangle index list.
    std::vector<std::uint32_t> indices;
    if (index_type != 0U && index_buffer_id != 0U) {
        const auto* ibuf = find_buffer(index_buffer_id);
        if (!ibuf) return kGpuErrNotFound;
        std::vector<std::byte> ib_bytes(static_cast<std::size_t>(ibuf->length));
        if (!memory.read(ibuf->guest_address, ib_bytes)) return kGpuErrBadArg;
        indices.reserve(index_count);
        for (std::uint32_t i = 0U; i < index_count; ++i) {
            if (index_type == 1U) {
                const std::size_t off = index_offset + static_cast<std::size_t>(i) * 2U;
                if (off + 2U > ib_bytes.size()) break;
                const std::uint32_t idx =
                    static_cast<std::uint32_t>(std::to_integer<unsigned char>(ib_bytes[off])) |
                    (static_cast<std::uint32_t>(std::to_integer<unsigned char>(ib_bytes[off + 1U])) << 8U);
                indices.push_back(idx);
            } else {
                const std::size_t off = index_offset + static_cast<std::size_t>(i) * 4U;
                if (off + 4U > ib_bytes.size()) break;
                indices.push_back(read_u32(ib_bytes, off));
            }
        }
    } else {
        indices.reserve(vertex_count);
        for (std::uint32_t i = 0U; i < vertex_count; ++i) indices.push_back(i);
    }

    // Read target color texture into host buffer for fast scanline rasterization.
    const std::size_t tex_bytes_len = static_cast<std::size_t>(color_tex->bytes_per_row) * color_tex->height;
    std::vector<std::byte> fb(tex_bytes_len);
    if (!memory.read(color_tex->guest_address, fb)) return kGpuErrBadArg;

    const bool depth_test = (flags & 1U) != 0U;
    const bool alpha_blend = (flags & 2U) != 0U;
    const float fw = static_cast<float>(color_tex->width);
    const float fh = static_cast<float>(color_tex->height);

    // Optional bound fragment texture for perspective-correct 2D sampling!
    const GpuTexture* frag_tex = pass.frag_texture_id != 0U ? find_texture(pass.frag_texture_id) : nullptr;
    std::vector<std::byte> frag_tex_bytes;
    if (frag_tex != nullptr) {
        frag_tex_bytes.resize(static_cast<std::size_t>(frag_tex->bytes_per_row) * frag_tex->height);
        if (!memory.read(frag_tex->guest_address, frag_tex_bytes)) {
            frag_tex = nullptr;
            frag_tex_bytes.clear();
        }
    }
    const bool samp_linear = (pass.frag_sampler_flags & 1U) != 0U;
    const bool samp_repeat = (pass.frag_sampler_flags & 2U) != 0U;
    const auto fetch_texel = [&](int tx, int ty, float& tr, float& tg, float& tb, float& ta) {
        const int tw = static_cast<int>(frag_tex->width);
        const int th = static_cast<int>(frag_tex->height);
        if (samp_repeat) {
            tx = ((tx % tw) + tw) % tw;
            ty = ((ty % th) + th) % th;
        } else {
            tx = std::clamp(tx, 0, tw - 1);
            ty = std::clamp(ty, 0, th - 1);
        }
        const std::size_t toff = static_cast<std::size_t>(ty) * frag_tex->bytes_per_row +
            static_cast<std::size_t>(tx) * 4U;
        std::array<std::byte, 4> raw{
            frag_tex_bytes[toff], frag_tex_bytes[toff + 1U],
            frag_tex_bytes[toff + 2U], frag_tex_bytes[toff + 3U]};
        unpack_pixel(frag_tex->format, raw, tr, tg, tb, ta);
    };
    const auto sample_frag_tex = [&](float u, float v, float& tr, float& tg, float& tb, float& ta) {
        const float fu = u * static_cast<float>(frag_tex->width) - 0.5f;
        const float fv = v * static_cast<float>(frag_tex->height) - 0.5f;
        if (!samp_linear) {
            fetch_texel(static_cast<int>(std::floor(u * static_cast<float>(frag_tex->width))),
                        static_cast<int>(std::floor(v * static_cast<float>(frag_tex->height))),
                        tr, tg, tb, ta);
            return;
        }
        const int x0 = static_cast<int>(std::floor(fu));
        const int y0 = static_cast<int>(std::floor(fv));
        const float fx = fu - static_cast<float>(x0);
        const float fy = fv - static_cast<float>(y0);
        float r00 = 0, g00 = 0, b00 = 0, a00 = 1;
        float r10 = 0, g10 = 0, b10 = 0, a10 = 1;
        float r01 = 0, g01 = 0, b01 = 0, a01 = 1;
        float r11 = 0, g11 = 0, b11 = 0, a11 = 1;
        fetch_texel(x0, y0, r00, g00, b00, a00);
        fetch_texel(x0 + 1, y0, r10, g10, b10, a10);
        fetch_texel(x0, y0 + 1, r01, g01, b01, a01);
        fetch_texel(x0 + 1, y0 + 1, r11, g11, b11, a11);
        const float w00 = (1.0f - fx) * (1.0f - fy);
        const float w10 = fx * (1.0f - fy);
        const float w01 = (1.0f - fx) * fy;
        const float w11 = fx * fy;
        tr = r00 * w00 + r10 * w10 + r01 * w01 + r11 * w11;
        tg = g00 * w00 + g10 * w10 + g01 * w01 + g11 * w11;
        tb = b00 * w00 + b10 * w10 + b01 * w01 + b11 * w11;
        ta = a00 * w00 + a10 * w10 + a01 * w01 + a11 * w11;
    };

    const auto raster_triangle = [&](ClipVertex v0, ClipVertex v1, ClipVertex v2) {
        if (v0.w <= 1e-6f || v1.w <= 1e-6f || v2.w <= 1e-6f) return;
        const float inv_w0 = 1.0f / v0.w;
        const float inv_w1 = 1.0f / v1.w;
        const float inv_w2 = 1.0f / v2.w;
        // Metal NDC: x in [-1,1], y in [-1,1] (+Y up -> top row is y=0), z in [0,1].
        const float sx0 = (v0.x * inv_w0 * 0.5f + 0.5f) * fw;
        const float sy0 = (0.5f - v0.y * inv_w0 * 0.5f) * fh;
        const float sz0 = v0.z * inv_w0;

        const float sx1 = (v1.x * inv_w1 * 0.5f + 0.5f) * fw;
        const float sy1 = (0.5f - v1.y * inv_w1 * 0.5f) * fh;
        const float sz1 = v1.z * inv_w1;

        const float sx2 = (v2.x * inv_w2 * 0.5f + 0.5f) * fw;
        const float sy2 = (0.5f - v2.y * inv_w2 * 0.5f) * fh;
        const float sz2 = v2.z * inv_w2;

        float area = edge_fn(sx0, sy0, sx1, sy1, sx2, sy2);
        if (std::fabs(area) < 1e-6f) return;
        const float sign = area > 0.0f ? 1.0f : -1.0f;
        const float inv_area = 1.0f / area;

        const int min_x = std::max(0, static_cast<int>(std::floor(std::min({sx0, sx1, sx2}))));
        const int max_x = std::min(static_cast<int>(color_tex->width) - 1,
                                   static_cast<int>(std::ceil(std::max({sx0, sx1, sx2}))));
        const int min_y = std::max(0, static_cast<int>(std::floor(std::min({sy0, sy1, sy2}))));
        const int max_y = std::min(static_cast<int>(color_tex->height) - 1,
                                   static_cast<int>(std::ceil(std::max({sy0, sy1, sy2}))));

        // Direct3D/Metal top-left edge rule so shared triangle edges are never double-blended.
        const auto is_top_left = [sign](float ax, float ay, float bx, float by) noexcept {
            const float dx = (bx - ax) * sign;
            const float dy = (by - ay) * sign;
            return (dy < 0.0f) || (dy == 0.0f && dx > 0.0f);
        };
        const bool tl0 = is_top_left(sx1, sy1, sx2, sy2);
        const bool tl1 = is_top_left(sx2, sy2, sx0, sy0);
        const bool tl2 = is_top_left(sx0, sy0, sx1, sy1);

        for (int y = min_y; y <= max_y; ++y) {
            const float py = static_cast<float>(y) + 0.5f;
            for (int x = min_x; x <= max_x; ++x) {
                const float px = static_cast<float>(x) + 0.5f;
                const float w0 = edge_fn(sx1, sy1, sx2, sy2, px, py);
                const float w1 = edge_fn(sx2, sy2, sx0, sy0, px, py);
                const float w2 = edge_fn(sx0, sy0, sx1, sy1, px, py);
                const float s0 = w0 * sign, s1 = w1 * sign, s2 = w2 * sign;
                if (s0 < 0.0f || s1 < 0.0f || s2 < 0.0f) continue;
                if ((s0 == 0.0f && !tl0) || (s1 == 0.0f && !tl1) || (s2 == 0.0f && !tl2)) continue;

                const float l0 = w0 * inv_area;
                const float l1 = w1 * inv_area;
                const float l2 = w2 * inv_area;
                const float z = l0 * sz0 + l1 * sz1 + l2 * sz2;
                const std::size_t depth_idx = static_cast<std::size_t>(y) * color_tex->width + static_cast<std::size_t>(x);
                if (depth_test && depth_idx < pass.scratch_depth.size()) {
                    if (z < 0.0f || z > 1.0f || z > pass.scratch_depth[depth_idx]) continue;
                    pass.scratch_depth[depth_idx] = z;
                }

                // Perspective-correct attribute interpolation.
                const float p0 = l0 * inv_w0;
                const float p1 = l1 * inv_w1;
                const float p2 = l2 * inv_w2;
                const float inv_p = 1.0f / (p0 + p1 + p2);
                float r = (p0 * v0.r + p1 * v1.r + p2 * v2.r) * inv_p;
                float g = (p0 * v0.g + p1 * v1.g + p2 * v2.g) * inv_p;
                float b = (p0 * v0.b + p1 * v1.b + p2 * v2.b) * inv_p;
                float a = (p0 * v0.a + p1 * v1.a + p2 * v2.a) * inv_p;
                const float u = (p0 * v0.u + p1 * v1.u + p2 * v2.u) * inv_p;
                const float v = (p0 * v0.v + p1 * v1.v + p2 * v2.v) * inv_p;
                if (ps_ir != nullptr) {
                    std::array<float, 4> in_col{r, g, b, a};
                    std::array<float, 2> in_uv{u, v};
                    std::array<float, 4> tint = pass.frag_tint;
                    std::array<float, 4> out_col = in_col;
                    std::array<float*, 8> ptrs{
                        in_col.data(), in_uv.data(), tint.data(), out_col.data(),
                        nullptr, nullptr, nullptr, nullptr};
                    constexpr std::array<std::size_t, 8> lens{4U, 2U, 4U, 4U, 0U, 0U, 0U, 0U};
                    const auto sample_trampoline = [](void* ctx, float su, float sv,
                                                      float& sr, float& sg, float& sb, float& sa) noexcept {
                        const auto& fn = *static_cast<const decltype(sample_frag_tex)*>(ctx);
                        fn(su, sv, sr, sg, sb, sa);
                    };
                    run_portable_float_ir(
                        *ps_ir, ptrs, lens,
                        frag_tex != nullptr ? sample_trampoline : nullptr,
                        frag_tex != nullptr ? const_cast<void*>(static_cast<const void*>(&sample_frag_tex)) : nullptr);
                    r = out_col[0]; g = out_col[1]; b = out_col[2]; a = out_col[3];
                } else {
                    if (frag_tex != nullptr) {
                        float tr = 1.0f, tg = 1.0f, tb = 1.0f, ta = 1.0f;
                        sample_frag_tex(u, v, tr, tg, tb, ta);
                        r *= tr;
                        g *= tg;
                        b *= tb;
                        a *= ta;
                    }
                    r *= pass.frag_tint[0];
                    g *= pass.frag_tint[1];
                    b *= pass.frag_tint[2];
                    a *= pass.frag_tint[3];
                }

                const std::size_t off = static_cast<std::size_t>(y) * color_tex->bytes_per_row +
                    static_cast<std::size_t>(x) * 4U;
                if (alpha_blend) {
                    std::array<std::byte, 4> dst_px{fb[off], fb[off + 1U], fb[off + 2U], fb[off + 3U]};
                    float dr = 0.0f, dg = 0.0f, db = 0.0f, da = 1.0f;
                    unpack_pixel(color_tex->format, dst_px, dr, dg, db, da);
                    const float inv_a = 1.0f - a;
                    r = r * a + dr * inv_a;
                    g = g * a + dg * inv_a;
                    b = b * a + db * inv_a;
                    a = a + da * inv_a;
                }
                std::array<std::byte, 4> px_out{};
                pack_pixel(color_tex->format, r, g, b, a, px_out);
                std::copy(px_out.begin(), px_out.end(), fb.begin() + static_cast<std::ptrdiff_t>(off));
            }
        }
    };

    if (topology == GpuPrimitiveType::triangle) {
        for (std::size_t i = 0U; i + 2U < indices.size(); i += 3U) {
            raster_triangle(fetch_vertex(indices[i]), fetch_vertex(indices[i + 1U]), fetch_vertex(indices[i + 2U]));
        }
    } else if (topology == GpuPrimitiveType::triangle_strip) {
        for (std::size_t i = 0U; i + 2U < indices.size(); ++i) {
            if ((i & 1U) == 0U) {
                raster_triangle(fetch_vertex(indices[i]), fetch_vertex(indices[i + 1U]), fetch_vertex(indices[i + 2U]));
            } else {
                raster_triangle(fetch_vertex(indices[i + 1U]), fetch_vertex(indices[i]), fetch_vertex(indices[i + 2U]));
            }
        }
    } else {
        return kGpuErrBadArg;
    }

    if (!memory.write(color_tex->guest_address, fb)) return kGpuErrBadArg;
    return kGpuOk;
}

std::uint32_t HostGpuDevice::submit_command_stream(
    GuestAddressSpace& memory, std::span<const std::byte> stream) {
    GpuRenderPassState pass{};
    std::size_t off = 0U;
    while (off + 8U <= stream.size()) {
        const auto op = static_cast<GpuCommandOp>(read_u32(stream, off));
        const std::uint32_t cmd_bytes = read_u32(stream, off + 4U);
        if (cmd_bytes < 8U || off + cmd_bytes > stream.size()) return kGpuErrBadArg;
        const auto payload = stream.subspan(off + 8U, cmd_bytes - 8U);
        off += cmd_bytes;

        switch (op) {
        case GpuCommandOp::nop:
            break;
        case GpuCommandOp::blit_fill_buffer: {
            if (payload.size() < 24U) return kGpuErrBadArg;
            const auto buf_id = read_u32(payload, 0U);
            const auto fill_val = static_cast<std::byte>(read_u32(payload, 4U) & 0xffU);
            const auto buf_off = read_u64(payload, 8U);
            const auto size = read_u64(payload, 16U);
            const auto* buf = find_buffer(buf_id);
            if (!buf) return kGpuErrNotFound;
            if (buf_off > buf->length || size > buf->length - buf_off) return kGpuErrBadArg;
            std::vector<std::byte> zeros(static_cast<std::size_t>(size), fill_val);
            if (!memory.write(buf->guest_address + buf_off, zeros)) return kGpuErrBadArg;
            break;
        }
        case GpuCommandOp::blit_copy_buffer: {
            if (payload.size() < 32U) return kGpuErrBadArg;
            const auto src_id = read_u32(payload, 0U);
            const auto dst_id = read_u32(payload, 4U);
            const auto src_off = read_u64(payload, 8U);
            const auto dst_off = read_u64(payload, 16U);
            const auto size = read_u64(payload, 24U);
            const auto* src = find_buffer(src_id);
            const auto* dst = find_buffer(dst_id);
            if (!src || !dst) return kGpuErrNotFound;
            if (src_off > src->length || size > src->length - src_off ||
                dst_off > dst->length || size > dst->length - dst_off) {
                return kGpuErrBadArg;
            }
            std::vector<std::byte> tmp(static_cast<std::size_t>(size));
            if (!memory.read(src->guest_address + src_off, tmp) ||
                !memory.write(dst->guest_address + dst_off, tmp)) {
                return kGpuErrBadArg;
            }
            break;
        }
        case GpuCommandOp::blit_copy_buffer_to_texture:
        case GpuCommandOp::blit_copy_texture_to_buffer: {
            if (payload.size() != 32U) return kGpuErrBadArg;
            const auto buf_id = read_u32(payload, 0U);
            const auto tex_id = read_u32(payload, 4U);
            const auto buf_off = read_u32(payload, 8U);
            const auto buf_bpr = read_u32(payload, 12U);
            const auto tx = read_u32(payload, 16U);
            const auto ty = read_u32(payload, 20U);
            const auto w = read_u32(payload, 24U);
            const auto h = read_u32(payload, 28U);
            const auto* buf = find_buffer(buf_id);
            const auto* tex = find_texture(tex_id);
            if (!buf || !tex) return kGpuErrNotFound;
            BlitRows texture{};
            if (!texture_rows(*tex, tx, ty, w, h, texture)) return kGpuErrBadArg;
            const std::size_t row_bytes = static_cast<std::size_t>(w) * bytes_per_pixel(tex->format);
            const auto extent = static_cast<std::uint64_t>(h - 1) * buf_bpr + row_bytes;
            if (buf_bpr < row_bytes || buf_off > buf->length || extent > buf->length - buf_off) return kGpuErrBadArg;
            const BlitRows buffer{buf->guest_address + buf_off, buf_bpr};
            const auto status = op == GpuCommandOp::blit_copy_buffer_to_texture
                ? blit_rows(memory, buffer, texture, row_bytes, h) : blit_rows(memory, texture, buffer, row_bytes, h);
            if (status) return status;
            break;
        }
        case GpuCommandOp::blit_copy_texture: {
            if (payload.size() != 32U) return kGpuErrBadArg;
            const auto* src = find_texture(read_u32(payload, 0));
            const auto* dst = find_texture(read_u32(payload, 4));
            if (!src || !dst) return kGpuErrNotFound;
            const auto w = read_u32(payload, 24), h = read_u32(payload, 28);
            BlitRows input{}, output{};
            if (src->format != dst->format || !texture_rows(*src, read_u32(payload, 8), read_u32(payload, 12), w, h, input) ||
                !texture_rows(*dst, read_u32(payload, 16), read_u32(payload, 20), w, h, output)) return kGpuErrBadArg;
            const auto status = blit_rows(memory, input, output, w * bytes_per_pixel(src->format), h);
            if (status) return status;
            break;
        }
        case GpuCommandOp::compute_dispatch: {
            if (payload.size() != 112U && payload.size() != 128U && payload.size() != 192U) return kGpuErrBadArg;
            const auto kernel_id = read_u32(payload, 0U);
            const auto grid_x = read_u32(payload, 4U);
            const auto grid_y = read_u32(payload, 8U);
            const auto grid_z = read_u32(payload, 12U);
            std::array<std::uint32_t, 8> buf_ids{};
            for (std::size_t i = 0U; i < 8U; ++i) buf_ids[i] = read_u32(payload, 16U + i * 4U);
            std::array<float, 16> uniforms{};
            for (std::size_t i = 0U; i < 16U; ++i) uniforms[i] = read_f32(payload, 48U + i * 4U);
            std::array<std::uint32_t, 4> tex_ids{};
            if (payload.size() >= 128U) {
                for (std::size_t i = 0U; i < 4U; ++i) tex_ids[i] = read_u32(payload, 112U + i * 4U);
            }
            std::array<std::uint64_t, 8> offsets{};
            if (payload.size() == 192U) {
                for (std::size_t i = 0; i < offsets.size(); ++i) offsets[i] = read_u64(payload, 128 + 8 * i);
            }
            const auto kit = kernels_.find(kernel_id);
            if (kit == kernels_.end()) return kGpuErrNotFound;
            const auto status = execute_compute(memory, kit->second, buf_ids, offsets, tex_ids, uniforms, grid_x, grid_y, grid_z);
            if (status != kGpuOk) return status;
            break;
        }
        case GpuCommandOp::render_begin_pass: {
            if (payload.size() < 32U) return kGpuErrBadArg;
            const auto color_id = read_u32(payload, 0U);
            const auto load_action = static_cast<GpuLoadAction>(read_u32(payload, 4U));
            const float cr = read_f32(payload, 8U);
            const float cg = read_f32(payload, 12U);
            const float cb = read_f32(payload, 16U);
            const float ca = read_f32(payload, 20U);
            const auto depth_id = read_u32(payload, 24U);
            const float clear_depth = read_f32(payload, 28U);
            const auto* tex = find_texture(color_id);
            if (!tex) return kGpuErrNotFound;
            pass.active = true;
            pass.color_texture_id = color_id;
            pass.depth_texture_id = depth_id;
            pass.viewport_w = tex->width;
            pass.viewport_h = tex->height;
            pass.load_action = load_action;
            pass.clear_rgba = {cr, cg, cb, ca};
            pass.clear_depth = clear_depth;
            pass.frag_pipeline_id = 0U;
            pass.frag_texture_id = 0U;
            pass.frag_sampler_flags = 1U;
            pass.frag_tint = {1.0f, 1.0f, 1.0f, 1.0f};
            pass.pending_hw_draws.clear();
            pass.scratch_depth.assign(static_cast<std::size_t>(tex->width) * tex->height, clear_depth);
            if (!hw_backend_ && load_action == GpuLoadAction::clear) {
                std::array<std::byte, 4> clear_px{};
                pack_pixel(tex->format, cr, cg, cb, ca, clear_px);
                std::vector<std::byte> fb(static_cast<std::size_t>(tex->bytes_per_row) * tex->height, std::byte{0});
                for (std::uint32_t y = 0U; y < tex->height; ++y) {
                    for (std::uint32_t x = 0U; x < tex->width; ++x) {
                        const std::size_t poff = static_cast<std::size_t>(y) * tex->bytes_per_row +
                            static_cast<std::size_t>(x) * 4U;
                        std::copy(clear_px.begin(), clear_px.end(), fb.begin() + static_cast<std::ptrdiff_t>(poff));
                    }
                }
                if (!memory.write(tex->guest_address, fb)) return kGpuErrBadArg;
            }
            break;
        }
        case GpuCommandOp::render_set_fragment_state: {
            if (payload.size() < 28U) return kGpuErrBadArg;
            pass.frag_pipeline_id = read_u32(payload, 0U);
            pass.frag_texture_id = read_u32(payload, 4U);
            pass.frag_sampler_flags = read_u32(payload, 8U);
            pass.frag_tint[0] = read_f32(payload, 12U);
            pass.frag_tint[1] = read_f32(payload, 16U);
            pass.frag_tint[2] = read_f32(payload, 20U);
            pass.frag_tint[3] = read_f32(payload, 24U);
            break;
        }
        case GpuCommandOp::render_draw_primitives: {
            if (payload.size() < 28U) return kGpuErrBadArg;
            const auto topo = static_cast<GpuPrimitiveType>(read_u32(payload, 0U));
            const auto vb_id = read_u32(payload, 4U);
            const auto vstride = read_u32(payload, 8U);
            const auto voff = read_u32(payload, 12U);
            const auto vcnt = read_u32(payload, 16U);
            const auto ub_id = read_u32(payload, 20U);
            const auto flags = read_u32(payload, 24U);
            if (hw_backend_) {
                const auto* vbuf = find_buffer(vb_id);
                if (!vbuf) return kGpuErrNotFound;
                GpuDrawCall call{};
                call.topology = topo;
                call.vertex_stride = vstride >= 32U ? vstride : 32U;
                call.vertex_count = vcnt;
                call.depth_test = (flags & 1U) != 0U;
                call.alpha_blend = (flags & 2U) != 0U;
                call.pipeline_id = pass.frag_pipeline_id;
                call.sampler_linear = (pass.frag_sampler_flags & 1U) != 0U;
                call.sampler_repeat = (pass.frag_sampler_flags & 2U) != 0U;
                call.frag_tint = pass.frag_tint;
                if (pass.frag_texture_id != 0U) {
                    if (const auto* ftex = find_texture(pass.frag_texture_id)) {
                        call.frag_tex_width = ftex->width;
                        call.frag_tex_height = ftex->height;
                        call.frag_tex_bpr = ftex->bytes_per_row;
                        call.frag_tex_format = ftex->format;
                        call.frag_tex_pixels.resize(static_cast<std::size_t>(ftex->bytes_per_row) * ftex->height);
                        if (!memory.read(ftex->guest_address, call.frag_tex_pixels)) return kGpuErrBadArg;
                    }
                }
                const std::size_t vbytes = static_cast<std::size_t>(vcnt) * call.vertex_stride;
                if (voff > vbuf->length || vbytes > vbuf->length - voff) return kGpuErrBadArg;
                call.vertex_bytes.resize(vbytes);
                if (!memory.read(vbuf->guest_address + voff, call.vertex_bytes)) return kGpuErrBadArg;
                if (ub_id != 0U) {
                    if (const auto* ubuf = find_buffer(ub_id); ubuf && ubuf->length >= 64U) {
                        std::array<std::byte, 64> raw{};
                        if (memory.read(ubuf->guest_address, raw)) {
                            for (std::size_t i = 0U; i < 16U; ++i) call.mvp[i] = read_f32(raw, i * 4U);
                        }
                    }
                }
                pass.pending_hw_draws.push_back(std::move(call));
            } else {
                const auto status = execute_draw_triangles(
                    memory, pass, topo, vb_id, vstride, voff, vcnt, 0U, 0U, 0U, 0U, ub_id, flags);
                if (status != kGpuOk) return status;
            }
            break;
        }
        case GpuCommandOp::render_draw_indexed: {
            if (payload.size() < 40U) return kGpuErrBadArg;
            const auto topo = static_cast<GpuPrimitiveType>(read_u32(payload, 0U));
            const auto vb_id = read_u32(payload, 4U);
            const auto vstride = read_u32(payload, 8U);
            const auto voff = read_u32(payload, 12U);
            const auto ib_id = read_u32(payload, 16U);
            const auto itype = read_u32(payload, 20U);
            const auto ioff = read_u32(payload, 24U);
            const auto icnt = read_u32(payload, 28U);
            const auto ub_id = read_u32(payload, 32U);
            const auto flags = read_u32(payload, 36U);
            if (hw_backend_) {
                const auto* vbuf = find_buffer(vb_id);
                const auto* ibuf = find_buffer(ib_id);
                if (!vbuf || !ibuf) return kGpuErrNotFound;
                GpuDrawCall call{};
                call.topology = topo;
                call.vertex_stride = vstride >= 32U ? vstride : 32U;
                call.index_type = itype;
                call.index_count = icnt;
                call.depth_test = (flags & 1U) != 0U;
                call.alpha_blend = (flags & 2U) != 0U;
                call.pipeline_id = pass.frag_pipeline_id;
                call.sampler_linear = (pass.frag_sampler_flags & 1U) != 0U;
                call.sampler_repeat = (pass.frag_sampler_flags & 2U) != 0U;
                call.frag_tint = pass.frag_tint;
                if (pass.frag_texture_id != 0U) {
                    if (const auto* ftex = find_texture(pass.frag_texture_id)) {
                        call.frag_tex_width = ftex->width;
                        call.frag_tex_height = ftex->height;
                        call.frag_tex_bpr = ftex->bytes_per_row;
                        call.frag_tex_format = ftex->format;
                        call.frag_tex_pixels.resize(static_cast<std::size_t>(ftex->bytes_per_row) * ftex->height);
                        if (!memory.read(ftex->guest_address, call.frag_tex_pixels)) return kGpuErrBadArg;
                    }
                }
                if (voff > vbuf->length) return kGpuErrBadArg;
                call.vertex_bytes.resize(static_cast<std::size_t>(vbuf->length - voff));
                if (!memory.read(vbuf->guest_address + voff, call.vertex_bytes)) return kGpuErrBadArg;
                const std::size_t ibytes = static_cast<std::size_t>(icnt) * (itype == 1U ? 2U : 4U);
                if (ioff > ibuf->length || ibytes > ibuf->length - ioff) return kGpuErrBadArg;
                call.index_bytes.resize(ibytes);
                if (!memory.read(ibuf->guest_address + ioff, call.index_bytes)) return kGpuErrBadArg;
                if (ub_id != 0U) {
                    if (const auto* ubuf = find_buffer(ub_id); ubuf && ubuf->length >= 64U) {
                        std::array<std::byte, 64> raw{};
                        if (memory.read(ubuf->guest_address, raw)) {
                            for (std::size_t i = 0U; i < 16U; ++i) call.mvp[i] = read_f32(raw, i * 4U);
                        }
                    }
                }
                pass.pending_hw_draws.push_back(std::move(call));
            } else {
                const auto status = execute_draw_triangles(
                    memory, pass, topo, vb_id, vstride, voff, 0U, ib_id, itype, ioff, icnt, ub_id, flags);
                if (status != kGpuOk) return status;
            }
            break;
        }
        case GpuCommandOp::render_end_pass: {
            if (pass.active && hw_backend_) {
                const auto* tex = find_texture(pass.color_texture_id);
                if (!tex) return kGpuErrNotFound;
                std::vector<std::byte> pixels(static_cast<std::size_t>(tex->bytes_per_row) * tex->height);
                if (pass.load_action == GpuLoadAction::load) {
                    if (!memory.read(tex->guest_address, pixels)) return kGpuErrBadArg;
                }
                if (!hw_backend_->execute_render_pass(
                        tex->width, tex->height, tex->format, pass.load_action,
                        pass.clear_rgba, pass.clear_depth, pass.pending_hw_draws,
                        pixels, tex->bytes_per_row)) {
                    return kGpuErrBadArg;
                }
                if (!memory.write(tex->guest_address, pixels)) return kGpuErrBadArg;
                pass.pending_hw_draws.clear();
            }
            pass.active = false;
            break;
        }
        case GpuCommandOp::present_texture: {
            if (payload.size() < 4U) return kGpuErrBadArg;
            const auto tex_id = read_u32(payload, 0U);
            const auto* tex = find_texture(tex_id);
            if (!tex) return kGpuErrNotFound;
            if (on_present_) {
                std::vector<std::byte> raw(static_cast<std::size_t>(tex->bytes_per_row) * tex->height);
                if (!memory.read(tex->guest_address, raw)) return kGpuErrBadArg;
                HostFramebuffer fb{};
                fb.width = tex->width;
                fb.height = tex->height;
                fb.stride = tex->width * 4U;
                fb.title = "mac-os-arm Metal GPU";
                fb.rgba.resize(static_cast<std::size_t>(fb.stride) * fb.height);
                for (std::uint32_t y = 0U; y < tex->height; ++y) {
                    for (std::uint32_t x = 0U; x < tex->width; ++x) {
                        const std::size_t src_off = static_cast<std::size_t>(y) * tex->bytes_per_row +
                            static_cast<std::size_t>(x) * 4U;
                        const std::size_t dst_off = static_cast<std::size_t>(y) * fb.stride +
                            static_cast<std::size_t>(x) * 4U;
                        const auto c0 = std::to_integer<std::uint8_t>(raw[src_off + 0U]);
                        const auto c1 = std::to_integer<std::uint8_t>(raw[src_off + 1U]);
                        const auto c2 = std::to_integer<std::uint8_t>(raw[src_off + 2U]);
                        const auto c3 = std::to_integer<std::uint8_t>(raw[src_off + 3U]);
                        if (tex->format == GpuPixelFormat::bgra8_unorm) {
                            fb.rgba[dst_off + 0U] = c2;
                            fb.rgba[dst_off + 1U] = c1;
                            fb.rgba[dst_off + 2U] = c0;
                            fb.rgba[dst_off + 3U] = c3;
                        } else {
                            fb.rgba[dst_off + 0U] = c0;
                            fb.rgba[dst_off + 1U] = c1;
                            fb.rgba[dst_off + 2U] = c2;
                            fb.rgba[dst_off + 3U] = c3;
                        }
                    }
                }
                on_present_(std::move(fb));
            }
            break;
        }
        case GpuCommandOp::present_drawable: {
            if (payload.size() < 4U) return kGpuErrBadArg;
            const auto tex_id = read_u32(payload, 0U);
            const auto* tex = find_texture(tex_id);
            if (!tex) return kGpuErrNotFound;
            if (tex->iosurface_id != 0U && on_present_drawable_) {
                on_present_drawable_(tex->iosurface_id);
            }
            break;
        }
        default: return kGpuErrBadArg;
        }
    }
    if (off != stream.size()) return kGpuErrBadArg;
    ++submitted_count_;
    return kGpuOk;
}

} // namespace macosarm
