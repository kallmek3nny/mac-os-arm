#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace macosarm {

class HostGpuHardwareBackend;
struct GpuDrawCall;

// Architecture-neutral pixel formats matching Apple MTLPixelFormat values.
enum class GpuPixelFormat : std::uint32_t {
    rgba8_unorm = 70U,
    bgra8_unorm = 80U,
    r32_float = 55U,
    depth32_float = 252U,
};

enum class GpuLoadAction : std::uint32_t {
    dont_care = 0U,
    load = 1U,
    clear = 2U,
};

enum class GpuPrimitiveType : std::uint32_t {
    point = 0U,
    line = 1U,
    triangle = 3U,
    triangle_strip = 4U,
};

// Portable 32-bit compute shader IR opcodes for architecture-neutral GPU
// compute translation (software reference execution and future Vulkan/D3D12
// shader lowering).
enum class GpuIrOp : std::uint8_t {
    nop = 0,
    ret = 1,
    mov_imm_u32 = 2,   // r[dst] = imm32
    mov_imm_f32 = 3,   // f[dst] = bit_cast<float>(imm32)
    get_tid_x = 4,     // r[dst] = tid.x
    get_tid_y = 5,     // r[dst] = tid.y
    get_tid_z = 6,     // r[dst] = tid.z
    get_grid_x = 7,    // r[dst] = grid.x
    load_f32 = 8,      // f[dst] = buf[src1].f32[r[src2]]
    store_f32 = 9,     // buf[dst].f32[r[src1]] = f[src2]
    load_u32 = 10,     // r[dst] = buf[src1].u32[r[src2]]
    store_u32 = 11,    // buf[dst].u32[r[src1]] = r[src2]
    add_f32 = 12,      // f[dst] = f[src1] + f[src2]
    sub_f32 = 13,      // f[dst] = f[src1] - f[src2]
    mul_f32 = 14,      // f[dst] = f[src1] * f[src2]
    div_f32 = 15,      // f[dst] = f[src1] / f[src2]
    fma_f32 = 16,      // f[dst] = f[src1] * f[src2] + f[dst]
    sqrt_f32 = 17,     // f[dst] = sqrt(f[src1])
    min_f32 = 18,      // f[dst] = min(f[src1], f[src2])
    max_f32 = 19,      // f[dst] = max(f[src1], f[src2])
    add_u32 = 20,      // r[dst] = r[src1] + r[src2]
    sub_u32 = 21,      // r[dst] = r[src1] - r[src2]
    mul_u32 = 22,      // r[dst] = r[src1] * r[src2]
    and_u32 = 23,      // r[dst] = r[src1] & r[src2]
    or_u32 = 24,       // r[dst] = r[src1] | r[src2]
    xor_u32 = 25,      // r[dst] = r[src1] ^ r[src2]
    u32_to_f32 = 26,   // f[dst] = float(r[src1])
    f32_to_u32 = 27,   // r[dst] = uint32(f[src1])
    load_uniform_f32 = 28, // f[dst] = uniform_f32[imm32]
    abs_f32 = 29,      // f[dst] = fabsf(f[src1])
    neg_f32 = 30,      // f[dst] = -f[src1]
    sin_f32 = 31,      // f[dst] = sinf(f[src1])
    cos_f32 = 32,      // f[dst] = cosf(f[src1])
    floor_f32 = 33,    // f[dst] = floorf(f[src1])
    ceil_f32 = 34,     // f[dst] = ceilf(f[src1])
    cmp_f32 = 35,      // r[dst] = cmp(f[src1], f[src2], pred=imm) ? 1 : 0
    select_f32 = 36,   // f[dst] = r[imm & 127] ? f[src1] : f[src2]
    shr_u32 = 37,      // r[dst] = r[src1] >> (r[src2] & 31)
    shl_u32 = 38,      // r[dst] = r[src1] << (r[src2] & 31)
    sample_2d_rgba = 39, // f[dst..dst+3] = sample2d(u=f[src1], v=f[src2])
    exp2_f32 = 40,     // f[dst] = exp2f(f[src1])
    log2_f32 = 41,     // f[dst] = log2f(f[src1])
    pow_f32 = 42,      // f[dst] = powf(f[src1], f[src2])
    fract_f32 = 43,    // f[dst] = f[src1] - floorf(f[src1])
    rsqrt_f32 = 44,    // f[dst] = 1.0f / sqrtf(f[src1])
    mov_u32 = 45,      // r[dst] = r[src1]
    mov_f32 = 46,      // f[dst] = f[src1]
    cmp_u32 = 47,      // r[dst] = cmp_u32(r[src1], r[src2], pred=imm) ? 1 : 0
    cmp_i32 = 48,      // r[dst] = cmp_i32(int32(r[src1]), int32(r[src2]), pred=imm) ? 1 : 0
    select_u32 = 49,   // r[dst] = r[imm & 127] ? r[src1] : r[src2]
    jmp = 50,          // pc = imm
    jmp_if_nz = 51,    // if (r[src1] != 0) pc = imm
    tex_read_2d = 52,  // f[dst..dst+3] = read2d(tex[imm & 3], x=r[src1], y=r[src2])
    tex_write_2d = 53, // write2d(tex[imm & 3], x=r[dst], y=r[src1], rgba=f[src2..src2+3])
    get_grid_y = 54,   // r[dst] = grid.y
    get_grid_z = 55,   // r[dst] = grid.z
    div_u32 = 56,      // r[dst] = r[src2] ? r[src1] / r[src2] : 0
    mod_u32 = 57,      // r[dst] = r[src2] ? r[src1] % r[src2] : 0
    jmp_if_z = 58,     // if (r[src1] == 0) pc = imm
    load_uniform_u32 = 59, // r[dst] = bit_cast<uint32>(uniform_f32[imm32])
    i32_to_f32 = 60,   // f[dst] = float(int32(r[src1]))
    f32_to_i32 = 61,   // r[dst] = uint32(int32(f[src1]))
};

struct GpuIrInstruction {
    GpuIrOp op{GpuIrOp::nop};
    std::uint8_t dst{};
    std::uint8_t src1{};
    std::uint8_t src2{};
    std::uint32_t imm{};
};

// Binary command stream opcodes submitted over IOConnectCallMethod selector 6.
enum class GpuCommandOp : std::uint32_t {
    nop = 0U,
    blit_fill_buffer = 1U,
    blit_copy_buffer = 2U,
    blit_copy_buffer_to_texture = 3U,
    blit_copy_texture_to_buffer = 4U,
    compute_dispatch = 5U, // 112-byte payload; optional 16-byte texture IDs, then eight uint64_t buffer offsets
    render_begin_pass = 6U,
    render_draw_primitives = 7U,
    render_draw_indexed = 8U,
    render_end_pass = 9U,
    present_texture = 10U,
    render_set_fragment_state = 11U,
    present_drawable = 12U,
    blit_copy_texture = 13U,
};

// External method selectors for MacOSArmGPUAccelerator user client.
inline constexpr std::uint32_t kGpuMethodGetCaps = 0U;
inline constexpr std::uint32_t kGpuMethodCreateBuffer = 1U;
inline constexpr std::uint32_t kGpuMethodDestroyBuffer = 2U;
inline constexpr std::uint32_t kGpuMethodCreateTexture = 3U;
inline constexpr std::uint32_t kGpuMethodDestroyTexture = 4U;
inline constexpr std::uint32_t kGpuMethodCreateKernel = 5U;
inline constexpr std::uint32_t kGpuMethodSubmitCommandBuffer = 6U;
inline constexpr std::uint32_t kGpuMethodCompileShader = 7U;
inline constexpr std::uint32_t kGpuMethodCompileMetallib = 8U;
inline constexpr std::uint32_t kGpuMethodCreateRenderPipeline = 9U;

struct GpuBuffer {
    std::uint32_t id{};
    std::uint64_t guest_address{};
    std::uint64_t length{};
    std::uint64_t mapped_size{};
    bool owns_mapping{true};
};

struct GpuTexture {
    std::uint32_t id{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t bytes_per_row{};
    GpuPixelFormat format{GpuPixelFormat::bgra8_unorm};
    std::uint64_t guest_address{};
    std::uint64_t alloc_size{};
    std::uint32_t iosurface_id{};
    bool owns_mapping{true};
};

struct GpuComputeKernel {
    std::uint32_t id{};
    std::vector<GpuIrInstruction> instructions;
    bool has_hw_shader{};
    std::uint32_t stage{0U}; // 0=compute, 1=vertex, 2=fragment
    std::string hlsl_source;
    std::string hlsl_entry;
    std::uint32_t read_texture_mask{0U};
    std::uint32_t write_texture_mask{0U};
    std::array<std::uint8_t, 8> buffer_strides{};
};

struct GpuRenderPipeline {
    std::uint32_t id{};
    std::uint32_t vs_shader_id{};
    std::uint32_t ps_shader_id{};
    std::uint32_t flags{}; // bit0=depth_test, bit1=alpha_blend
    bool has_hw_pipeline{};
};

struct GpuRenderPassState {
    bool active{};
    std::uint32_t color_texture_id{};
    std::uint32_t depth_texture_id{};
    std::uint32_t viewport_w{};
    std::uint32_t viewport_h{};
    GpuLoadAction load_action{GpuLoadAction::load};
    std::array<float, 4> clear_rgba{0.0f, 0.0f, 0.0f, 1.0f};
    float clear_depth{1.0f};
    std::uint32_t frag_pipeline_id{0U};
    std::uint32_t frag_texture_id{0U};
    std::uint32_t frag_sampler_flags{1U}; // bit0=linear, bit1=repeat
    std::array<float, 4> frag_tint{1.0f, 1.0f, 1.0f, 1.0f};
    std::vector<float> scratch_depth;
    std::vector<GpuDrawCall> pending_hw_draws;
};

// Architecture-neutral GPU device & command-stream execution backend.
// Resources live in GuestAddressSpace (unified memory) or zero-copy IOSurface
// mappings, keeping CPU/GPU memory coherent with Apple Silicon Metal semantics.
class HostGpuDevice {
public:
    explicit HostGpuDevice(HostFramebufferCallback on_present = {}, bool enable_hardware = true);
    ~HostGpuDevice();

    using DrawablePresentCallback = std::function<void(std::uint32_t iosurface_id)>;
    void set_on_present_drawable(DrawablePresentCallback cb) { on_present_drawable_ = std::move(cb); }

    [[nodiscard]] std::string device_name() const;
    [[nodiscard]] std::uint64_t recommended_working_set_size() const noexcept;
    [[nodiscard]] bool is_hardware_accelerated() const noexcept;

    [[nodiscard]] std::uint32_t create_buffer(
        GuestAddressSpace& memory, std::uint64_t length,
        std::uint64_t& out_guest_address);
    [[nodiscard]] std::uint32_t destroy_buffer(
        GuestAddressSpace& memory, std::uint32_t buffer_id);

    [[nodiscard]] std::uint32_t create_texture(
        GuestAddressSpace& memory,
        std::uint32_t width, std::uint32_t height, GpuPixelFormat format,
        std::uint32_t iosurface_id, std::uint64_t existing_guest_va,
        std::uint32_t existing_bpr, std::uint64_t existing_alloc_size,
        std::uint64_t& out_guest_address, std::uint32_t& out_bpr);
    [[nodiscard]] std::uint32_t destroy_texture(
        GuestAddressSpace& memory, std::uint32_t texture_id);

    [[nodiscard]] std::uint32_t create_compute_kernel(
        std::span<const GpuIrInstruction> instructions);

    // Compile Apple Metal Shading Language (MSL) source for a named entry point
    // to both hardware HLSL/DXBC (when available) and portable compute IR.
    [[nodiscard]] std::uint32_t compile_msl_shader(
        std::string_view msl_source, std::string_view entry_name, std::uint32_t stage);

    // Parse an Apple .metallib ("MTLB") binary archive or standalone AIR/LLVM bitcode
    // and compile a named entry point to hardware HLSL/DXBC and portable compute IR.
    [[nodiscard]] std::uint32_t compile_metallib_shader(
        std::span<const std::byte> metallib_bytes, std::string_view entry_name);

    // Link compiled vertex + fragment shaders into a render pipeline object.
    [[nodiscard]] std::uint32_t create_render_pipeline(
        std::uint32_t vs_shader_id, std::uint32_t ps_shader_id, std::uint32_t flags);

    // Execute a packed binary GPU command stream synchronously against guest memory.
    [[nodiscard]] std::uint32_t submit_command_stream(
        GuestAddressSpace& memory, std::span<const std::byte> stream);

    [[nodiscard]] const GpuBuffer* find_buffer(std::uint32_t id) const noexcept;
    [[nodiscard]] const GpuTexture* find_texture(std::uint32_t id) const noexcept;
    [[nodiscard]] std::uint64_t submitted_command_buffers() const noexcept { return submitted_count_; }

private:
    [[nodiscard]] std::uint32_t execute_compute(
        GuestAddressSpace& memory,
        const GpuComputeKernel& kernel,
        std::span<const std::uint32_t, 8> buffer_ids,
        std::span<const std::uint64_t, 8> buffer_offsets,
        std::span<const std::uint32_t, 4> texture_ids,
        std::span<const float, 16> uniforms,
        std::uint32_t grid_x, std::uint32_t grid_y, std::uint32_t grid_z);

    [[nodiscard]] std::uint32_t execute_draw_triangles(
        GuestAddressSpace& memory,
        GpuRenderPassState& pass,
        GpuPrimitiveType topology,
        std::uint32_t vertex_buffer_id,
        std::uint32_t vertex_stride,
        std::uint32_t vertex_offset,
        std::uint32_t vertex_count,
        std::uint32_t index_buffer_id,
        std::uint32_t index_type, // 0=none, 1=uint16, 2=uint32
        std::uint32_t index_offset,
        std::uint32_t index_count,
        std::uint32_t uniform_buffer_id,
        std::uint32_t flags);

    HostFramebufferCallback on_present_;
    DrawablePresentCallback on_present_drawable_;
    std::unique_ptr<HostGpuHardwareBackend> hw_backend_;
    std::unordered_map<std::uint32_t, GpuBuffer> buffers_;
    std::unordered_map<std::uint32_t, GpuTexture> textures_;
    std::unordered_map<std::uint32_t, GpuComputeKernel> kernels_;
    std::unordered_map<std::uint32_t, GpuRenderPipeline> render_pipelines_;
    std::uint32_t next_buffer_id_{1U};
    std::uint32_t next_texture_id_{1U};
    std::uint32_t next_kernel_id_{1U};
    std::uint32_t next_pipeline_id_{1U};
    std::uint64_t submitted_count_{0U};
};

} // namespace macosarm
