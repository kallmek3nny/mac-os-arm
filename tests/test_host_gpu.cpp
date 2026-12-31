#include "macosarm/address_space.hpp"
#include "macosarm/air_metallib.hpp"
#include "macosarm/darwin_iokit.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/host_gpu.hpp"
#include "macosarm/host_gpu_d3d11.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/msl_translator.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <optional>
#include <span>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++g_failures;
    }
}

void append_u32(std::vector<std::byte>& out, std::uint32_t v) {
    out.push_back(static_cast<std::byte>(v & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 24U) & 0xffU));
}

void append_u64(std::vector<std::byte>& out, std::uint64_t v) {
    append_u32(out, static_cast<std::uint32_t>(v));
    append_u32(out, static_cast<std::uint32_t>(v >> 32U));
}

void append_f32(std::vector<std::byte>& out, float v) {
    append_u32(out, std::bit_cast<std::uint32_t>(v));
}

void put_u32(std::span<std::byte> b, std::size_t off, std::uint32_t v) {
    b[off] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 3U])) << 24U);
}

void test_host_gpu_blit_compute_and_render(bool enable_hardware) {
    GuestAddressSpace vm;
    std::optional<HostFramebuffer> presented;
    HostGpuDevice gpu([&presented](HostFramebuffer fb) { presented = std::move(fb); }, enable_hardware);
    if (enable_hardware) {
        std::cout << "HostGpuDevice active adapter: " << gpu.device_name()
                  << " (hw=" << (gpu.is_hardware_accelerated() ? "yes" : "no") << ")\n";
    }

    // 1. Allocate 3 shared GPU buffers for SAXPY (out[i] = a * x[i] + y[i]) and hypot_vec.
    std::uint64_t va_x = 0, va_y = 0, va_out = 0, va_copy = 0, va_hyp = 0;
    const auto bx = gpu.create_buffer(vm, 256U, va_x);
    const auto by = gpu.create_buffer(vm, 256U, va_y);
    const auto bout = gpu.create_buffer(vm, 256U, va_out);
    const auto bcopy = gpu.create_buffer(vm, 256U, va_copy);
    const auto bhyp = gpu.create_buffer(vm, 256U, va_hyp);
    expect(bx != 0U && by != 0U && bout != 0U && bcopy != 0U && bhyp != 0U, "created GPU buffers");

    std::vector<std::byte> init_x, init_y;
    for (int i = 0; i < 64; ++i) {
        append_f32(init_x, 3.0f * static_cast<float>(i + 1));
        append_f32(init_y, 4.0f * static_cast<float>(i + 1));
    }
    expect(static_cast<bool>(vm.write(va_x, init_x)) && static_cast<bool>(vm.write(va_y, init_y)),
           "wrote input floats to unified guest GPU buffers");

    // Compile TWO real MSL compute shaders -> HLSL/DXBC (on D3D11) + portable compute IR!
    constexpr const char* kMslLib =
        "kernel void saxpy(device const float* x [[buffer(0)]], device const float* y [[buffer(1)]],"
        " device float* out [[buffer(2)]], constant float& a [[buffer(3)]], uint id [[thread_position_in_grid]]) {"
        " out[id] = a * x[id] + y[id]; }\n"
        "kernel void hypot_vec(device const float* a [[buffer(0)]], device const float* b [[buffer(1)]],"
        " device float* c [[buffer(2)]], uint tid [[thread_position_in_grid]]) {"
        " c[tid] = sqrt(a[tid] * a[tid] + b[tid] * b[tid]); }\n";
    const auto kid_saxpy = gpu.compile_msl_shader(kMslLib, "saxpy", 0U);
    const auto kid_hypot = gpu.compile_msl_shader(kMslLib, "hypot_vec", 0U);
    expect(kid_saxpy != 0U && kid_hypot != 0U, "compiled both MSL compute shaders");

    // Also verify MSL->HLSL translation for vertex and fragment stages.
    const auto vs_hlsl = translate_msl_shader("vertex float4 vs_main() { return 0; }", "vs_main", GpuShaderStage::vertex);
    const auto ps_hlsl = translate_msl_shader("fragment float4 ps_main() { return 0; }", "ps_main", GpuShaderStage::fragment);
    expect(vs_hlsl.has_value() && vs_hlsl->hlsl_target == "vs_5_0" &&
           ps_hlsl.has_value() && ps_hlsl->hlsl_target == "ps_5_0",
           "translated MSL vertex and fragment stages to HLSL 5.0");

    // 2. Create 64x64 BGRA8Unorm render target texture + vertex buffer for RGB triangle.
    std::uint64_t va_tex = 0;
    std::uint32_t tex_bpr = 0;
    const auto tid = gpu.create_texture(vm, 64U, 64U, GpuPixelFormat::bgra8_unorm, 0U, 0U, 0U, 0U, va_tex, tex_bpr);
    expect(tid != 0U && va_tex != 0U && tex_bpr == 256U, "created 64x64 BGRA GPU texture");

    std::uint64_t va_vb = 0;
    const auto vb = gpu.create_buffer(vm, 96U, va_vb);
    expect(vb != 0U && va_vb != 0U, "created vertex buffer");
    std::vector<std::byte> verts;
    const auto push_v = [&](float x, float y, float z, float r, float g, float b) {
        append_f32(verts, x); append_f32(verts, y); append_f32(verts, z); append_f32(verts, 1.0f);
        append_f32(verts, r); append_f32(verts, g); append_f32(verts, b); append_f32(verts, 1.0f);
    };
    push_v( 0.0f,  0.8f, 0.2f, 1.0f, 0.0f, 0.0f);
    push_v(-0.8f, -0.8f, 0.2f, 0.0f, 1.0f, 0.0f);
    push_v( 0.8f, -0.8f, 0.2f, 0.0f, 0.0f, 1.0f);
    expect(static_cast<bool>(vm.write(va_vb, verts)), "wrote triangle vertices");

    // Build combined Compute(saxpy) + Compute(hypot_vec) + Blit + Render + Present command stream.
    std::vector<std::byte> cmds;
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmds, 8U + 112U);
    append_u32(cmds, kid_saxpy);
    append_u32(cmds, 64U); append_u32(cmds, 1U); append_u32(cmds, 1U);
    append_u32(cmds, bx); append_u32(cmds, by); append_u32(cmds, bout);
    for (int i = 3; i < 8; ++i) append_u32(cmds, 0U);
    append_f32(cmds, 2.5f);
    for (int i = 1; i < 16; ++i) append_f32(cmds, 0.0f);

    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmds, 8U + 112U);
    append_u32(cmds, kid_hypot);
    append_u32(cmds, 64U); append_u32(cmds, 1U); append_u32(cmds, 1U);
    append_u32(cmds, bx); append_u32(cmds, by); append_u32(cmds, bhyp);
    for (int i = 3; i < 8; ++i) append_u32(cmds, 0U);
    for (int i = 0; i < 16; ++i) append_f32(cmds, 0.0f);

    // (b) Blit copy bout -> bcopy
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::blit_copy_buffer));
    append_u32(cmds, 8U + 32U);
    append_u32(cmds, bout); append_u32(cmds, bcopy);
    append_u64(cmds, 0U); append_u64(cmds, 0U); append_u64(cmds, 256U);

    // (c) Begin render pass (clear navy blue)
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmds, 8U + 32U);
    append_u32(cmds, tid);
    append_u32(cmds, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmds, 0.0f); append_f32(cmds, 0.0f); append_f32(cmds, 0.2f); append_f32(cmds, 1.0f);
    append_u32(cmds, 0U);
    append_f32(cmds, 1.0f);

    // (d) Draw RGB triangle with depth test
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmds, 8U + 28U);
    append_u32(cmds, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmds, vb);
    append_u32(cmds, 32U); // stride
    append_u32(cmds, 0U);  // offset
    append_u32(cmds, 3U);  // count
    append_u32(cmds, 0U);  // identity MVP
    append_u32(cmds, 1U);  // depth_test

    // (e) End pass + present
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmds, 8U);
    append_u32(cmds, static_cast<std::uint32_t>(GpuCommandOp::present_texture));
    append_u32(cmds, 12U);
    append_u32(cmds, tid);

    expect(gpu.submit_command_stream(vm, cmds) == 0U, "GPU command stream executed cleanly");
    expect(gpu.submitted_command_buffers() == 1U, "command buffer counter incremented");

    // Verify SAXPY + hypot_vec results.
    std::vector<std::byte> out_bytes(256U), hyp_bytes(256U);
    expect(static_cast<bool>(vm.read(va_copy, out_bytes)) && static_cast<bool>(vm.read(va_hyp, hyp_bytes)),
           "read compute outputs");
    bool saxpy_ok = true, hypot_ok = true;
    for (int i = 0; i < 64; ++i) {
        const float got = std::bit_cast<float>(get_u32(out_bytes, static_cast<std::size_t>(i) * 4U));
        const float want = 2.5f * (3.0f * static_cast<float>(i + 1)) + (4.0f * static_cast<float>(i + 1));
        if (std::fabs(got - want) > 1e-3f) saxpy_ok = false;
        const float got_h = std::bit_cast<float>(get_u32(hyp_bytes, static_cast<std::size_t>(i) * 4U));
        const float want_h = 5.0f * static_cast<float>(i + 1);
        if (std::fabs(got_h - want_h) > 1e-3f) hypot_ok = false;
    }
    expect(saxpy_ok, "SAXPY MSL compute shader + blit copy produced exact float values");
    expect(hypot_ok, "hypot_vec MSL compute shader produced exact Pythagorean norms");

    // Verify rendered triangle center pixel and presented RGBA framebuffer.
    expect(presented.has_value() && presented->width == 64U && presented->height == 64U,
           "present_texture delivered HostFramebuffer");
    if (presented) {
        expect(presented->rgba[0] == 0U && presented->rgba[1] == 0U &&
               presented->rgba[2] == 51U && presented->rgba[3] == 255U,
               "corner pixel matches clear color");
        const std::size_t center = (32U * 64U + 32U) * 4U;
        expect(presented->rgba[center + 0U] > 60U &&
               presented->rgba[center + 1U] > 60U &&
               presented->rgba[center + 2U] > 60U &&
               presented->rgba[center + 3U] == 255U,
               "center pixel shows interpolated RGB triangle");
    }

    expect(gpu.destroy_texture(vm, tid) == 0U, "destroy GPU texture");
    expect(gpu.destroy_buffer(vm, vb) == 0U, "destroy vertex buffer");
}

void test_iokit_accelerator_property_and_csrctl() {
    GuestAddressSpace vm;
    MachContext ctx;
    constexpr std::uint64_t kBuf = 0x20000000ULL;
    (void)vm.map(kBuf, 0x10000U, Protection::read | Protection::write, Protection::read | Protection::write);
    const auto io_main = install_host_gpu(ctx);
    expect(io_main != 0U && (ctx.csr_active_config() & 0x2U) == 0x2U,
           "install_host_gpu enables CSR_ALLOW_UNRESTRICTED_FS");

    auto run_mach = [&](std::int64_t trap, std::array<std::uint64_t, 8> args) {
        CpuState st{};
        st.pc = 0x100004004ULL;
        for (std::size_t i = 0; i < 8; ++i) st.x[i] = args[i];
        st.x[16] = static_cast<std::uint64_t>(trap);
        const ExecutionResult stop{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
        (void)dispatch_mach_trap(st, vm, stop, ctx, nullptr, nullptr, false);
        return st.x[0];
    };

    const auto reply = static_cast<std::uint32_t>(run_mach(kMachTrapReplyPort, {}));
    // Match IOAccelerator via io_service_get_matching_service_bin (2880)
    IoPropertyMap match;
    match["IOProviderClass"] = IoPropertyValue{IoPropertyValue::Kind::string, false, 0, 64, "IOAccelerator", {}, {}};
    const auto mbin = serialize_iokit_dictionary(match);
    std::vector<std::byte> mreq(36U + ((mbin.size() + 3U) & ~3U), std::byte{0});
    put_u32(mreq, 0, 19U | (21U << 8U));
    put_u32(mreq, 4, static_cast<std::uint32_t>(mreq.size()));
    put_u32(mreq, 8, io_main);
    put_u32(mreq, 12, reply);
    put_u32(mreq, 20, 2880U);
    mreq[28] = std::byte{1};
    put_u32(mreq, 32, static_cast<std::uint32_t>(mbin.size()));
    std::copy(mbin.begin(), mbin.end(), mreq.begin() + 36);
    expect(static_cast<bool>(vm.write(kBuf, mreq)), "write IOAccelerator match request");
    expect(run_mach(kMachTrapMessageOverwrite, {kBuf, 3U, mreq.size(), 64U, reply, 0, 0, 0}) == 0U,
           "IOAccelerator match RPC succeeded");
    std::array<std::byte, 64> mrep{};
    expect(static_cast<bool>(vm.read(kBuf, mrep)), "read IOAccelerator match reply");
    const std::uint32_t accel_port = get_u32(mrep, 28U);
    expect(accel_port != 0U, "found MacOSArmGPUAccelerator via IOAccelerator");

    // Query MetalPluginName property via io_registry_entry_get_property_bin_buf (2889)
    const char plane[] = "IOService";
    const char prop[] = "MetalPluginName";
    std::vector<std::byte> preq;
    preq.resize(24U, std::byte{0});
    put_u32(preq, 0, 19U | (21U << 8U));
    put_u32(preq, 8, accel_port);
    put_u32(preq, 12, reply);
    put_u32(preq, 20, 2889U);
    // NDR
    append_u32(preq, 0U); append_u32(preq, 1U);
    // plane c_string
    append_u32(preq, 0U); append_u32(preq, sizeof(plane));
    for (char c : plane) preq.push_back(static_cast<std::byte>(c));
    while ((preq.size() & 3U) != 0U) preq.push_back(std::byte{0});
    // propName c_string
    append_u32(preq, 0U); append_u32(preq, sizeof(prop));
    for (char c : prop) preq.push_back(static_cast<std::byte>(c));
    while ((preq.size() & 3U) != 0U) preq.push_back(std::byte{0});
    // options(4) + buf(8) + bufsize(8)
    append_u32(preq, 0U);
    append_u64(preq, kBuf + 0x4000U);
    append_u64(preq, 0x1000U);
    put_u32(preq, 4U, static_cast<std::uint32_t>(preq.size()));

    expect(static_cast<bool>(vm.write(kBuf, preq)), "write get_property_bin_buf request");
    expect(run_mach(kMachTrapMessageOverwrite, {kBuf, 3U, preq.size(), 128U, reply, 0, 0, 0}) == 0U,
           "get_property_bin_buf succeeded");
    std::array<std::byte, 64> prep{};
    expect(static_cast<bool>(vm.read(kBuf, prep)) && get_u32(prep, 20U) == 2989U, "reply ID == 2989");
    const std::uint32_t got_len = get_u32(prep, 52U);
    expect(got_len > 8U, "MetalPluginName serialized directly into guest buf");
    std::vector<std::byte> prop_bin(got_len);
    expect(static_cast<bool>(vm.read(kBuf + 0x4000U, prop_bin)) && get_u32(prop_bin, 0U) == 0x000000d3U,
           "OSSerializeBinary MetalPluginName payload valid");
}

#include "test_air_blend_bc.inc"
#include "test_air_graphics_bc.inc"
#include "test_air_vec4_bc.inc"
#include "test_air_textured_bc.inc"
#include "test_air_cfg_bc.inc"
#include "test_air_tex2d_bc.inc"

void test_metallib_and_air_bitcode(bool enable_hw) {
    const auto bc_span = std::as_bytes(std::span{kAirBlendBitcode});
    MetallibFunctionInfo fn{};
    fn.name = "air_blend";
    fn.stage = GpuShaderStage::compute;
    fn.bitcode.assign(bc_span.begin(), bc_span.end());

    // 1. Round-trip Apple MTLB .metallib archive builder + parser.
    const std::array<MetallibFunctionInfo, 1> funcs{fn};
    const auto mtlb = build_metallib(funcs);
    expect(mtlb.size() > 88U + bc_span.size(), "build_metallib produced non-empty MTLB archive");
    const auto parsed = parse_metallib(mtlb);
    expect(parsed.has_value() && parsed->functions.size() == 1U &&
           parsed->functions[0].name == "air_blend" &&
           parsed->functions[0].stage == GpuShaderStage::compute &&
           parsed->functions[0].bitcode.size() == bc_span.size(),
           "parse_metallib round-trips MTLB function metadata and bitcode slice");

    // 2. Translate AIR/LLVM bitcode into both HLSL SM 5.0 and portable GpuIrOp compute bytecode.
    const auto translated = translate_metallib_shader(mtlb, "air_blend");
    expect(translated.has_value() && !translated->hlsl_source.empty() &&
           !translated->portable_compute_ir.empty() &&
           translated->hlsl_source.find("sqrt(") != std::string::npos &&
           translated->hlsl_source.find("mad(") != std::string::npos,
           "translate_metallib_shader lowers LLVM/AIR bitcode to HLSL SM 5.0 + portable IR");

    // 3. Execute precompiled .metallib compute shader on HostGpuDevice (software OR RTX 4060 D3D11).
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const std::uint32_t kid = gpu.compile_metallib_shader(mtlb, "air_blend");
    expect(kid != 0U, "HostGpuDevice::compile_metallib_shader compiled MTLB/AIR shader");

    std::uint64_t va_a = 0U, va_b = 0U, va_out = 0U, va_k = 0U;
    const auto ba = gpu.create_buffer(vm, 64U * 4U, va_a);
    const auto bb = gpu.create_buffer(vm, 64U * 4U, va_b);
    const auto bout = gpu.create_buffer(vm, 64U * 4U, va_out);
    const auto bk = gpu.create_buffer(vm, 4U, va_k);
    expect(ba && bb && bout && bk, "create buffers for AIR compute test");

    std::array<float, 64> ha{}, hb{};
    for (std::size_t i = 0U; i < 64U; ++i) {
        // Alternate x > y and x < y to exercise fcmp ogt + fneg + select on BOTH backends!
        ha[i] = (i % 2U == 0U) ? 4.0f * static_cast<float>(i + 1U) : 3.0f * static_cast<float>(i + 1U);
        hb[i] = (i % 2U == 0U) ? 3.0f * static_cast<float>(i + 1U) : 4.0f * static_cast<float>(i + 1U);
    }
    const float hk = 2.0f;
    expect(static_cast<bool>(vm.write(va_a, std::as_bytes(std::span{ha}))), "write buf a");
    expect(static_cast<bool>(vm.write(va_b, std::as_bytes(std::span{hb}))), "write buf b");
    expect(static_cast<bool>(vm.write(va_k, std::as_bytes(std::span{&hk, 1U}))), "write buf k");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U);
    append_u32(cmd, kid);
    append_u32(cmd, 64U);
    append_u32(cmd, 1U);
    append_u32(cmd, 1U);
    append_u32(cmd, ba);
    append_u32(cmd, bb);
    append_u32(cmd, bout);
    append_u32(cmd, bk);
    for (int i = 4; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_u32(cmd, 0U);

    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit AIR/metallib compute dispatch");

    std::array<float, 64> hout{};
    expect(static_cast<bool>(vm.read(va_out, std::as_writable_bytes(std::span{hout}))), "read AIR output");
    bool all_ok = true;
    for (std::size_t i = 0U; i < 64U; ++i) {
        const float mag = 5.0f * static_cast<float>(i + 1U) * 2.0f + 1.0f;
        const float want = (i % 2U == 0U) ? mag : -mag;
        if (std::fabs(hout[i] - want) > 0.002f) {
            all_ok = false;
            break;
        }
    }
    expect(all_ok, enable_hw ? "AIR/metallib compute output exact on hardware D3D11"
                             : "AIR/metallib compute output exact on portable software IR");
}

void test_textured_indexed_blended_render(bool enable_hw) {
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);

    // 1. Compile custom MSL vertex + textured/tinted fragment shaders and link pipeline.
    constexpr std::string_view kGfxMsl =
        "vertex float4 textured_vs(float4 pos, float4 col, float2 uv) { return pos; }\n"
        "fragment float4 textured_fs(texture2d<float> tex, sampler samp, float4 col, float2 uv, constant float4& tint) {\n"
        "    return tex.sample(samp, uv) * col * tint;\n"
        "}\n";
    const auto vs_id = gpu.compile_msl_shader(kGfxMsl, "textured_vs", 1U);
    const auto ps_id = gpu.compile_msl_shader(kGfxMsl, "textured_fs", 2U);
    expect(vs_id != 0U && ps_id != 0U, "compile custom MSL vertex + fragment shaders");
    const auto pipe_id = gpu.create_render_pipeline(vs_id, ps_id, 3U /* depth + alpha_blend */);
    expect(pipe_id != 0U, "create custom textured render pipeline");

    // 2. Create 64x64 RGBA8 target texture + 16x16 RGBA8 checkerboard source texture.
    std::uint64_t target_va = 0U, src_va = 0U;
    std::uint32_t target_bpr = 0U, src_bpr = 0U;
    const auto target_tid = gpu.create_texture(
        vm, 64U, 64U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, target_va, target_bpr);
    const auto src_tid = gpu.create_texture(
        vm, 16U, 16U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, src_va, src_bpr);
    expect(target_tid != 0U && src_tid != 0U, "create target and checkerboard textures");

    std::vector<std::byte> checker(static_cast<std::size_t>(src_bpr) * 16U, std::byte{0});
    for (std::uint32_t y = 0U; y < 16U; ++y) {
        for (std::uint32_t x = 0U; x < 16U; ++x) {
            const bool cell = (((x / 8U) ^ (y / 8U)) & 1U) != 0U;
            const std::size_t p = static_cast<std::size_t>(y) * src_bpr + static_cast<std::size_t>(x) * 4U;
            checker[p + 0U] = std::byte{cell ? std::uint8_t{240} : std::uint8_t{0}};
            checker[p + 1U] = std::byte{cell ? std::uint8_t{20}  : std::uint8_t{240}};
            checker[p + 2U] = std::byte{cell ? std::uint8_t{220} : std::uint8_t{250}};
            checker[p + 3U] = std::byte{255};
        }
    }
    expect(static_cast<bool>(vm.write(src_va, checker)), "upload 16x16 checkerboard texture");

    // 3. Upload 40-byte-stride full-screen quad vertices + uint16_t index buffer.
    struct TexVert { float x, y, z, w, r, g, b, a, u, v; };
    const std::array<TexVert, 4> qv{{
        {-1.0f,  1.0f, 0.2f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f,  1.0f, 0.2f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 0.0f},
        { 1.0f, -1.0f, 0.2f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f, -1.0f, 0.2f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 1.0f},
    }};
    const std::array<std::uint16_t, 6> qi{0U, 1U, 2U, 0U, 2U, 3U};
    std::uint64_t vb_va = 0U, ib_va = 0U;
    const auto vb = gpu.create_buffer(vm, sizeof(qv) + 16, vb_va);
    const auto ib = gpu.create_buffer(vm, sizeof(qi) + 4, ib_va);
    std::uint64_t matrix_va{};
    const auto matrix = gpu.create_buffer(vm, 128, matrix_va);
    const std::array<float, 16> identity{1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};
    expect(matrix && vm.write(matrix_va + 64, std::as_bytes(std::span{identity})), "prepare offset matrix");
    expect(vb && ib, "create quad vertex and index buffers");
    expect(static_cast<bool>(vm.write(vb_va + 16, std::as_bytes(std::span{qv}))), "write quad vertices");
    expect(static_cast<bool>(vm.write(ib_va + 4, std::as_bytes(std::span{qi}))), "write quad indices");

    std::vector<std::byte> cmd;
    // Clear target to solid black (0,0,0,1), draw checkerboard with alpha=0.5 blend -> values halved!
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, target_tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe_id);
    append_u32(cmd, src_tid);
    append_u32(cmd, 0U); // nearest + clamp
    append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 0.5f);

    const auto draw_start = cmd.size();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_indexed));
    append_u32(cmd, 8U + 44U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, 40U);
    append_u32(cmd, 16U);
    append_u32(cmd, ib);
    append_u32(cmd, 1U); // uint16
    append_u32(cmd, 4U);
    append_u32(cmd, 6U);
    append_u32(cmd, matrix);
    append_u32(cmd, 3U); // depth_test + alpha_blend
    append_u32(cmd, 64U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);

    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit textured indexed blended render pass");
    std::vector<std::byte> out(static_cast<std::size_t>(target_bpr) * 64U);
    expect(static_cast<bool>(vm.read(target_va, out)), "read rendered textured quad");

    // Top-left quadrant (16,16): cyan (0,240,250) * 0.5 alpha over black => (~0, ~120, ~125)
    // Top-right quadrant (48,16): magenta (240,20,220) * 0.5 alpha over black => (~120, ~10, ~110)
    const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
        const std::size_t p = static_cast<std::size_t>(y) * target_bpr + static_cast<std::size_t>(x) * 4U;
        return std::array<std::uint8_t, 4>{
            std::to_integer<std::uint8_t>(out[p + 0U]),
            std::to_integer<std::uint8_t>(out[p + 1U]),
            std::to_integer<std::uint8_t>(out[p + 2U]),
            std::to_integer<std::uint8_t>(out[p + 3U]),
        };
    };
    const auto tl = px_at(16U, 16U);
    const auto tr = px_at(48U, 16U);
    expect(tl[0] <= 10U && tl[1] >= 105U && tl[1] <= 135U && tl[2] >= 110U && tl[2] <= 140U,
           enable_hw ? "hardware D3D11 sampled & alpha-blended cyan checkerboard cell"
                     : "software reference sampled & alpha-blended cyan checkerboard cell");
    expect(tr[0] >= 105U && tr[0] <= 135U && tr[1] <= 25U && tr[2] >= 95U && tr[2] <= 125U,
           enable_hw ? "hardware D3D11 sampled & alpha-blended magenta checkerboard cell"
                     : "software reference sampled & alpha-blended magenta checkerboard cell");
    for (const auto [field, value] : std::array<std::array<unsigned, 2>, 5>{{
             {12, 20}, {20, 3}, {24, 1}, {28, 7}, {40, 68}}}) {
        auto bad = cmd;
        bad[draw_start + 8 + field] = static_cast<std::byte>(value);
        expect(gpu.submit_command_stream(vm, bad) == 0xe00002c2U, "invalid indexed draw slice is rejected on both backends");
    }
    const std::array<std::byte, 2> invalid_index{std::byte{4}, std::byte{0}};
    expect(vm.write(ib_va + 4, invalid_index) && gpu.submit_command_stream(vm, cmd) == 0xe00002c2U,
           "index cannot address a vertex beyond the logical buffer");
}

void test_metallib_vertex_fragment_pipeline(bool enable_hw) {
    const auto bc_span = std::as_bytes(std::span{kAirGraphicsBitcode});
    MetallibFunctionInfo vs_fn{"air_vs", GpuShaderStage::vertex, {bc_span.begin(), bc_span.end()}};
    MetallibFunctionInfo fs_fn{"air_fs", GpuShaderStage::fragment, {bc_span.begin(), bc_span.end()}};
    const std::array<MetallibFunctionInfo, 2> funcs{vs_fn, fs_fn};
    const auto mtlb = build_metallib(funcs);

    const auto parsed = parse_metallib(mtlb);
    expect(parsed.has_value() && parsed->functions.size() == 2U &&
           parsed->functions[0].stage == GpuShaderStage::vertex &&
           parsed->functions[1].stage == GpuShaderStage::fragment,
           "parse_metallib decodes multi-stage vertex + fragment MTLB archive");

    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const auto vs_id = gpu.compile_metallib_shader(mtlb, "air_vs");
    const auto fs_id = gpu.compile_metallib_shader(mtlb, "air_fs");
    expect(vs_id != 0U && fs_id != 0U, "compile AIR vertex and fragment shaders from MTLB archive");
    const auto pipe_id = gpu.create_render_pipeline(vs_id, fs_id, 1U);
    expect(pipe_id != 0U, "create render pipeline from compiled AIR .metallib VS + PS");

    std::uint64_t target_va = 0U;
    std::uint32_t target_bpr = 0U;
    const auto target_tid = gpu.create_texture(
        vm, 64U, 64U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, target_va, target_bpr);
    expect(target_tid != 0U, "create target texture for AIR graphics pass");

    struct VertexUv { float x, y, z, w, r, g, b, a, u, v; };
    const std::array<VertexUv, 6> qv{{
        {-1.0f,  1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  0.0f, 0.0f},
        { 1.0f,  1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  1.0f, 0.0f},
        { 1.0f, -1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  1.0f, 1.0f},
        {-1.0f,  1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  0.0f, 0.0f},
        { 1.0f, -1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  1.0f, 1.0f},
        {-1.0f, -1.0f, 0.25f, 1.0f,  0.80f, 0.20f, 0.10f, 1.0f,  0.0f, 1.0f},
    }};
    const std::array<float, 16> mvp{
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f,
    };
    std::uint64_t vb_va = 0U, ub_va = 0U;
    const auto vb = gpu.create_buffer(vm, sizeof(qv), vb_va);
    const auto ub = gpu.create_buffer(vm, sizeof(mvp) + 64, ub_va);
    expect(vb && ub, "create vertex & MVP buffers for AIR graphics test");
    expect(static_cast<bool>(vm.write(vb_va, std::as_bytes(std::span{qv}))), "write AIR quad vertices");
    expect(static_cast<bool>(vm.write(ub_va + 64, std::as_bytes(std::span{mvp}))), "write AIR MVP matrix");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, target_tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f);

    // air_fs computes: out.r = col.r*tint.r, out.g = col.g*tint.g + 0.25*u, out.b = col.b*tint.b + 0.25*v!
    // With col=(0.8, 0.2, 0.1, 1.0), tint=(0.5, 1.0, 1.0, 1.0):
    //   at center (u=0.5, v=0.5): R = 0.40 (~102), G = 0.20 + 0.125 = 0.325 (~83), B = 0.10 + 0.125 = 0.225 (~57)!
    //   at bottom-right (u~0.9, v~0.9): G ~ 0.425 (~108), B ~ 0.325 (~83)!
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe_id);
    append_u32(cmd, 0U);
    append_u32(cmd, 0U);
    append_f32(cmd, 0.5f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, 40U);
    append_u32(cmd, 0U);
    append_u32(cmd, 6U);
    append_u32(cmd, ub);
    append_u32(cmd, 1U);
    append_u32(cmd, 64U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);

    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit AIR .metallib VS+PS render pass");
    std::vector<std::byte> out(static_cast<std::size_t>(target_bpr) * 64U);
    expect(static_cast<bool>(vm.read(target_va, out)), "read AIR VS+PS rendered texture");

    const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
        const std::size_t p = static_cast<std::size_t>(y) * target_bpr + static_cast<std::size_t>(x) * 4U;
        return std::array<std::uint8_t, 4>{
            std::to_integer<std::uint8_t>(out[p + 0U]),
            std::to_integer<std::uint8_t>(out[p + 1U]),
            std::to_integer<std::uint8_t>(out[p + 2U]),
            std::to_integer<std::uint8_t>(out[p + 3U]),
        };
    };
    const auto mid = px_at(32U, 32U);
    const auto br = px_at(58U, 58U);
    expect(mid[0] >= 94U && mid[0] <= 110U && mid[1] >= 75U && mid[1] <= 92U && mid[2] >= 50U && mid[2] <= 66U,
           enable_hw ? "hardware D3D11 AIR .metallib VS+PS center pixel matches exact shader math"
                     : "software reference AIR .metallib VS+PS center pixel matches exact shader math");
    expect(br[1] > mid[1] + 15U && br[2] > mid[2] + 15U,
           enable_hw ? "hardware D3D11 AIR .metallib PS UV gradient verified"
                     : "software reference AIR .metallib PS UV gradient verified");
}

void test_metallib_vec4_simd(bool enable_hw) {
    const auto bc_span = std::as_bytes(std::span{kAirVec4Bitcode});
    MetallibFunctionInfo fn{"air_vec4_mix", GpuShaderStage::compute, {bc_span.begin(), bc_span.end()}};
    const std::array<MetallibFunctionInfo, 1> funcs{fn};
    const auto mtlb = build_metallib(funcs);

    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const auto kid = gpu.compile_metallib_shader(mtlb, "air_vec4_mix");
    expect(kid != 0U, enable_hw ? "compile SIMD <4 x float> AIR .metallib shader (D3D11)"
                                : "compile SIMD <4 x float> AIR .metallib shader (software)");

    constexpr std::size_t kCount = 16U;
    std::uint64_t va_a = 0U, va_b = 0U, va_out = 0U;
    const auto ba = gpu.create_buffer(vm, kCount * 16U, va_a);
    const auto bb = gpu.create_buffer(vm, kCount * 16U, va_b);
    const auto bout = gpu.create_buffer(vm, kCount * 16U, va_out);
    expect(ba && bb && bout, "create vec4 SIMD buffers");

    std::array<float, kCount * 4U> ha{}, hb{};
    for (std::size_t i = 0U; i < kCount; ++i) {
        const float base = static_cast<float>(i + 1U);
        ha[i * 4U + 0U] = base;
        ha[i * 4U + 1U] = base + 1.0f;
        ha[i * 4U + 2U] = base + 2.0f;
        ha[i * 4U + 3U] = base + 3.0f;
        hb[i * 4U + 0U] = 2.0f;
        hb[i * 4U + 1U] = 3.0f;
        hb[i * 4U + 2U] = 4.0f;
        hb[i * 4U + 3U] = 5.0f;
    }
    expect(static_cast<bool>(vm.write(va_a, std::as_bytes(std::span{ha}))), "write vec4 a");
    expect(static_cast<bool>(vm.write(va_b, std::as_bytes(std::span{hb}))), "write vec4 b");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U);
    append_u32(cmd, kid);
    append_u32(cmd, static_cast<std::uint32_t>(kCount));
    append_u32(cmd, 1U);
    append_u32(cmd, 1U);
    append_u32(cmd, ba);
    append_u32(cmd, bb);
    append_u32(cmd, bout);
    for (int i = 3; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_u32(cmd, 0U);
    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit SIMD <4 x float> compute dispatch");

    std::array<float, kCount * 4U> hout{};
    expect(static_cast<bool>(vm.read(va_out, std::as_writable_bytes(std::span{hout}))), "read vec4 out");
    bool ok = true;
    for (std::size_t i = 0U; i < kCount; ++i) {
        const float z0 = ha[i * 4U + 0U] * hb[i * 4U + 0U] + 0.5f;
        const float z1 = ha[i * 4U + 1U] * hb[i * 4U + 1U] + 1.0f;
        const float z2 = ha[i * 4U + 2U] * hb[i * 4U + 2U] + 1.5f;
        const float z3 = ha[i * 4U + 3U] * hb[i * 4U + 3U] + 2.0f;
        // Swizzled {z.w, z.z, z.y, z.x}:
        if (std::fabs(hout[i * 4U + 0U] - z3) > 0.002f ||
            std::fabs(hout[i * 4U + 1U] - z2) > 0.002f ||
            std::fabs(hout[i * 4U + 2U] - z1) > 0.002f ||
            std::fabs(hout[i * 4U + 3U] - z0) > 0.002f) {
            ok = false;
            break;
        }
    }
    expect(ok, enable_hw ? "hardware D3D11 <4 x float> fmuladd + shufflevector exact results"
                         : "software IR <4 x float> fmuladd + shufflevector exact results");
}

void test_metallib_textured_and_math(bool enable_hw) {
    const auto g_bc = std::as_bytes(std::span{kAirGraphicsBitcode});
    const auto t_bc = std::as_bytes(std::span{kAirTexturedBitcode});
    const std::array<MetallibFunctionInfo, 3> funcs{{
        {"air_vs", GpuShaderStage::vertex, {g_bc.begin(), g_bc.end()}},
        {"air_tex_frag", GpuShaderStage::fragment, {t_bc.begin(), t_bc.end()}},
        {"air_math_kernel", GpuShaderStage::compute, {t_bc.begin(), t_bc.end()}},
    }};
    const auto mtlb = build_metallib(funcs);

    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const auto vs_id = gpu.compile_metallib_shader(mtlb, "air_vs");
    const auto fs_id = gpu.compile_metallib_shader(mtlb, "air_tex_frag");
    const auto cs_id = gpu.compile_metallib_shader(mtlb, "air_math_kernel");
    expect(vs_id != 0U && fs_id != 0U && cs_id != 0U,
           enable_hw ? "compile AIR 2D-textured PS + math CS from MTLB (D3D11)"
                     : "compile AIR 2D-textured PS + math CS from MTLB (software)");
    const auto pipe_id = gpu.create_render_pipeline(vs_id, fs_id, 1U);
    expect(pipe_id != 0U, "create textured AIR .metallib render pipeline");

    // 1. 2x2 RGBA checkerboard source texture:
    //    (0,0)=Red (255,0,0,255), (1,0)=Green (0,255,0,255),
    //    (0,1)=Blue (0,0,255,255), (1,1)=Yellow (255,255,0,255).
    std::uint64_t src_va = 0U, target_va = 0U;
    std::uint32_t src_bpr = 0U, target_bpr = 0U;
    const auto src_tid = gpu.create_texture(
        vm, 2U, 2U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, src_va, src_bpr);
    const auto target_tid = gpu.create_texture(
        vm, 64U, 64U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, target_va, target_bpr);
    expect(src_tid != 0U && target_tid != 0U, "create 2x2 source & 64x64 target textures");

    std::vector<std::byte> checker(static_cast<std::size_t>(src_bpr) * 2U, std::byte{0});
    const auto set_px = [&](std::uint32_t x, std::uint32_t y, std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a) {
        const std::size_t p = static_cast<std::size_t>(y) * src_bpr + static_cast<std::size_t>(x) * 4U;
        checker[p + 0U] = std::byte{r};
        checker[p + 1U] = std::byte{g};
        checker[p + 2U] = std::byte{b};
        checker[p + 3U] = std::byte{a};
    };
    set_px(0U, 0U, 255U, 0U, 0U, 255U);
    set_px(1U, 0U, 0U, 255U, 0U, 255U);
    set_px(0U, 1U, 0U, 0U, 255U, 255U);
    set_px(1U, 1U, 255U, 255U, 0U, 255U);
    expect(static_cast<bool>(vm.write(src_va, checker)), "write 2x2 checkerboard texture");

    struct VertexUv { float x, y, z, w, r, g, b, a, u, v; };
    const std::array<VertexUv, 6> qv{{
        {-1.0f,  1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f,  1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 0.0f},
        { 1.0f, -1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f,  1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f, -1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f, -1.0f, 0.25f, 1.0f,  1.0f, 1.0f, 1.0f, 1.0f,  0.0f, 1.0f},
    }};
    const std::array<float, 16> mvp{
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f,
    };
    std::uint64_t vb_va = 0U, ub_va = 0U;
    const auto vb = gpu.create_buffer(vm, sizeof(qv), vb_va);
    const auto ub = gpu.create_buffer(vm, sizeof(mvp), ub_va);
    expect(vb && ub, "create vertex & MVP buffers for textured AIR test");
    expect(static_cast<bool>(vm.write(vb_va, std::as_bytes(std::span{qv}))), "write quad verts");
    expect(static_cast<bool>(vm.write(ub_va, std::as_bytes(std::span{mvp}))), "write identity MVP");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, target_tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f);

    // Bind 2x2 texture + nearest sampler (flags=0), tint=(0.5, 1.0, 1.0, 1.0) so Red becomes ~128!
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe_id);
    append_u32(cmd, src_tid);
    append_u32(cmd, 0U); // nearest, clamp
    append_f32(cmd, 0.5f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, 40U);
    append_u32(cmd, 0U);
    append_u32(cmd, 6U);
    append_u32(cmd, ub);
    append_u32(cmd, 1U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);

    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit textured AIR .metallib render pass");
    std::vector<std::byte> out(static_cast<std::size_t>(target_bpr) * 64U);
    expect(static_cast<bool>(vm.read(target_va, out)), "read textured AIR render target");

    const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
        const std::size_t p = static_cast<std::size_t>(y) * target_bpr + static_cast<std::size_t>(x) * 4U;
        return std::array<std::uint8_t, 4>{
            std::to_integer<std::uint8_t>(out[p + 0U]),
            std::to_integer<std::uint8_t>(out[p + 1U]),
            std::to_integer<std::uint8_t>(out[p + 2U]),
            std::to_integer<std::uint8_t>(out[p + 3U]),
        };
    };
    const auto tl = px_at(16U, 16U); // tinted Red -> (~128, 0, 0, 255)
    const auto tr = px_at(48U, 16U); // Green -> (0, 255, 0, 255)
    const auto bl = px_at(16U, 48U); // Blue -> (0, 0, 255, 255)
    const auto br = px_at(48U, 48U); // tinted Yellow -> (~128, 255, 0, 255)
    expect(tl[0] >= 120U && tl[0] <= 136U && tl[1] <= 8U && tl[2] <= 8U &&
               tr[0] <= 8U && tr[1] >= 245U && tr[2] <= 8U &&
               bl[0] <= 8U && bl[1] <= 8U && bl[2] >= 245U &&
               br[0] >= 120U && br[0] <= 136U && br[1] >= 245U && br[2] <= 8U,
           enable_hw ? "hardware D3D11 AIR sample_texture_2d + saturate 4 quadrants exact"
                     : "software IR AIR sample_texture_2d + saturate 4 quadrants exact");

    // 2. air_math_kernel: dot + clamp + fract + rsqrt
    constexpr std::size_t kM = 8U;
    std::uint64_t ma_va = 0U, mb_va = 0U, mo_va = 0U;
    const auto ma = gpu.create_buffer(vm, kM * 16U, ma_va);
    const auto mb = gpu.create_buffer(vm, kM * 16U, mb_va);
    const auto mo = gpu.create_buffer(vm, kM * 4U, mo_va);
    std::array<float, kM * 4U> ha{}, hb{};
    for (std::size_t i = 0U; i < kM; ++i) {
        const float x = static_cast<float>(i);
        ha[i * 4U + 0U] = x; ha[i * 4U + 1U] = 1.0f; ha[i * 4U + 2U] = 0.5f; ha[i * 4U + 3U] = 0.25f;
        hb[i * 4U + 0U] = 2.0f; hb[i * 4U + 1U] = 1.0f; hb[i * 4U + 2U] = 2.0f; hb[i * 4U + 3U] = 4.0f;
    }
    expect(static_cast<bool>(vm.write(ma_va, std::as_bytes(std::span{ha}))), "write math a");
    expect(static_cast<bool>(vm.write(mb_va, std::as_bytes(std::span{hb}))), "write math b");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U);
    append_u32(cmd, cs_id);
    append_u32(cmd, static_cast<std::uint32_t>(kM));
    append_u32(cmd, 1U);
    append_u32(cmd, 1U);
    append_u32(cmd, ma);
    append_u32(cmd, mb);
    append_u32(cmd, mo);
    for (int i = 3; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_u32(cmd, 0U);
    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit AIR math intrinsics compute dispatch");

    std::array<float, kM> ho{};
    expect(static_cast<bool>(vm.read(mo_va, std::as_writable_bytes(std::span{ho}))), "read math out");
    bool math_ok = true;
    for (std::size_t i = 0U; i < kM; ++i) {
        const float d = static_cast<float>(i) * 2.0f + 1.0f + 1.0f + 1.0f;
        const float c = std::clamp(d, 0.0f, 10.0f);
        const float fr = (c * 0.25f) - std::floor(c * 0.25f);
        const float want = c + fr + 0.5f;
        if (std::fabs(ho[i] - want) > 0.005f) {
            math_ok = false;
            break;
        }
    }
    expect(math_ok, enable_hw ? "hardware D3D11 AIR dot/clamp/fract/rsqrt exact"
                              : "software IR AIR dot/clamp/fract/rsqrt exact");
}

void test_metallib_control_flow_loops(bool enable_hw) {
    const auto g_bc = std::as_bytes(std::span{kAirGraphicsBitcode});
    const auto c_bc = std::as_bytes(std::span{kAirCfgBitcode});
    std::vector<MetallibFunctionInfo> funcs{
        {"air_vs", GpuShaderStage::vertex, {g_bc.begin(), g_bc.end()}},
        {"air_loop_sum", GpuShaderStage::compute, {c_bc.begin(), c_bc.end()}},
        {"air_mandel_frag", GpuShaderStage::fragment, {c_bc.begin(), c_bc.end()}},
    };
    const auto mtlb = build_metallib(funcs);

    GuestAddressSpace vm;
    HostGpuDevice gpu(nullptr, enable_hw);
    const auto vs_id = gpu.compile_metallib_shader(mtlb, "air_vs");
    const auto cs_id = gpu.compile_metallib_shader(mtlb, "air_loop_sum");
    const auto fs_id = gpu.compile_metallib_shader(mtlb, "air_mandel_frag");
    expect(vs_id != 0U && cs_id != 0U && fs_id != 0U,
           enable_hw ? "compile multi-block AIR CFG loop CS + Mandelbrot PS from MTLB (D3D11)"
                     : "compile multi-block AIR CFG loop CS + Mandelbrot PS from MTLB (software)");

    // 1. air_loop_sum compute kernel (3 blocks, forward-referenced loop exit, PHI, fcmp, select, icmp, br).
    constexpr std::size_t kN = 8U;
    std::uint64_t in_va = 0U, out_va = 0U;
    const auto in_buf = gpu.create_buffer(vm, kN * 4U, in_va);
    const auto out_buf = gpu.create_buffer(vm, kN * 4U, out_va);
    const std::array<float, kN> h_in = {0.25f, 0.5f, 0.75f, 1.0f, 1.5f, 2.0f, 3.0f, 4.0f};
    expect(static_cast<bool>(vm.write(in_va, std::as_bytes(std::span{h_in}))), "write CFG loop inputs");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U);
    append_u32(cmd, cs_id);
    append_u32(cmd, static_cast<std::uint32_t>(kN));
    append_u32(cmd, 1U);
    append_u32(cmd, 1U);
    append_u32(cmd, in_buf);
    append_u32(cmd, out_buf);
    for (int i = 2; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_u32(cmd, 0U);
    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit AIR CFG loop compute dispatch");

    std::array<float, kN> h_out{};
    expect(static_cast<bool>(vm.read(out_va, std::as_writable_bytes(std::span{h_out}))), "read CFG loop outputs");
    bool loop_ok = true;
    for (std::size_t t = 0U; t < kN; ++t) {
        float acc = 0.0f;
        for (int i = 0; i < 6; ++i) {
            if (acc < 3.0f) acc = acc + h_in[t] + static_cast<float>(i) * 0.25f;
            else acc = acc * 0.5f + 1.0f;
        }
        if (std::fabs(h_out[t] - acc) > 0.002f) {
            loop_ok = false;
            break;
        }
    }
    expect(loop_ok, enable_hw ? "hardware D3D11 AIR multi-block loop+PHI+branch compute exact"
                              : "software IR AIR multi-block loop+PHI+branch compute exact");

    // 2. air_mandel_frag Mandelbrot fractal fragment shader (4 blocks, 4 PHIs, early break, 16-iter loop).
    const auto pipe_id = gpu.create_render_pipeline(vs_id, fs_id, 0U);
    expect(pipe_id != 0U, "create Mandelbrot AIR CFG render pipeline");

    constexpr std::uint32_t kW = 32U, kH = 32U;
    std::uint64_t target_va = 0U;
    std::uint32_t target_bpr = 0U;
    const auto target_tid = gpu.create_texture(
        vm, kW, kH, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, target_va, target_bpr);
    expect(target_tid != 0U, "create Mandelbrot target texture");

    struct Vertex { float pos[4]; float col[4]; float uv[2]; };
    const Vertex quad[6] = {
        {{-1.0f,  1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {0.0f, 0.0f}},
        {{ 1.0f,  1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {1.0f, 0.0f}},
        {{-1.0f, -1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {0.0f, 1.0f}},
        {{ 1.0f,  1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {1.0f, 0.0f}},
        {{ 1.0f, -1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {1.0f, 1.0f}},
        {{-1.0f, -1.0f, 0.0f, 1.0f}, {1.0f, 0.8f, 1.0f, 1.0f}, {0.0f, 1.0f}},
    };
    const float mvp[16] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f,
    };
    std::uint64_t vb_va = 0U, ub_va = 0U;
    const auto vb = gpu.create_buffer(vm, sizeof(quad), vb_va);
    const auto ub = gpu.create_buffer(vm, sizeof(mvp), ub_va);
    expect(static_cast<bool>(vm.write(vb_va, std::as_bytes(std::span{quad}))), "write Mandelbrot quad");
    expect(static_cast<bool>(vm.write(ub_va, std::as_bytes(std::span{mvp}))), "write Mandelbrot MVP");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, target_tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe_id);
    append_u32(cmd, 0U);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, static_cast<std::uint32_t>(sizeof(Vertex)));
    append_u32(cmd, 0U);
    append_u32(cmd, 6U);
    append_u32(cmd, ub);
    append_u32(cmd, 0U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);
    expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit Mandelbrot AIR CFG render pass");

    std::vector<std::byte> out(static_cast<std::size_t>(target_bpr) * kH);
    expect(static_cast<bool>(vm.read(target_va, out)), "read Mandelbrot target");
    const auto px_at = [&](std::uint32_t x, std::uint32_t y) -> std::array<unsigned, 4> {
        const std::size_t off = static_cast<std::size_t>(y) * target_bpr + static_cast<std::size_t>(x) * 4U;
        return {std::to_integer<unsigned>(out[off + 0U]), std::to_integer<unsigned>(out[off + 1U]),
                std::to_integer<unsigned>(out[off + 2U]), std::to_integer<unsigned>(out[off + 3U])};
    };
    // Center (16, 16) -> uv ~ (0.5, 0.5) -> c ~ (-0.5, 0.0): INSIDE Mandelbrot set (iter=16 -> R=255, B=0).
    // Corner (1, 1) -> uv ~ (0.04, 0.04) -> c ~ (-1.88, -1.10): OUTSIDE Mandelbrot set (iter<=1 -> R<=20, B>=230).
    const auto inside = px_at(16U, 16U);
    const auto outside = px_at(1U, 1U);
    expect(inside[0] >= 245U && inside[1] >= 195U && inside[2] <= 10U &&
               outside[0] <= 25U && outside[2] >= 225U,
           enable_hw ? "hardware D3D11 AIR Mandelbrot 16-iter CFG fragment shader exact"
                     : "software IR AIR Mandelbrot 16-iter CFG fragment shader exact");
}

void test_metallib_compute_2d_textures(bool enable_hw) {
    const auto bc = std::as_bytes(std::span{kAirTex2dBitcode});
    std::vector<MetallibFunctionInfo> funcs{
        {"air_tex_invert_tint", GpuShaderStage::compute, {bc.begin(), bc.end()}},
    };
    const auto mtlb = build_metallib(funcs);

    GuestAddressSpace vm;
    HostGpuDevice gpu(nullptr, enable_hw);
    const auto cs_id = gpu.compile_metallib_shader(mtlb, "air_tex_invert_tint");
    expect(cs_id != 0U,
           enable_hw ? "compile AIR 2D compute texture read/write kernel (D3D11)"
                     : "compile AIR 2D compute texture read/write kernel (software)");

    constexpr std::uint32_t kW = 16U, kH = 16U;
    for (const auto fmt : {GpuPixelFormat::rgba8_unorm, GpuPixelFormat::bgra8_unorm}) {
        std::uint64_t in_va = 0U, out_va = 0U;
        std::uint32_t in_bpr = 0U, out_bpr = 0U;
        const auto in_tid = gpu.create_texture(vm, kW, kH, fmt, 0U, 0U, 0U, 0U, in_va, in_bpr);
        const auto out_tid = gpu.create_texture(vm, kW, kH, fmt, 0U, 0U, 0U, 0U, out_va, out_bpr);
        expect(in_tid != 0U && out_tid != 0U, "create 2D compute input/output textures");

        std::vector<std::byte> src(static_cast<std::size_t>(in_bpr) * kH, std::byte{0});
        for (std::uint32_t y = 0U; y < kH; ++y) {
            for (std::uint32_t x = 0U; x < kW; ++x) {
                const auto r = static_cast<std::uint8_t>(x * 16U);
                const auto g = static_cast<std::uint8_t>(y * 16U);
                const auto b = static_cast<std::uint8_t>((x + y) * 8U);
                const std::size_t off = static_cast<std::size_t>(y) * in_bpr + static_cast<std::size_t>(x) * 4U;
                if (fmt == GpuPixelFormat::bgra8_unorm) {
                    src[off + 0U] = std::byte{b}; src[off + 1U] = std::byte{g};
                    src[off + 2U] = std::byte{r}; src[off + 3U] = std::byte{255U};
                } else {
                    src[off + 0U] = std::byte{r}; src[off + 1U] = std::byte{g};
                    src[off + 2U] = std::byte{b}; src[off + 3U] = std::byte{255U};
                }
            }
        }
        expect(static_cast<bool>(vm.write(in_va, src)), "write compute input 2D texture");

        std::vector<std::byte> cmd;
        append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
        append_u32(cmd, 8U + 48U + 64U + 16U);
        append_u32(cmd, cs_id);
        append_u32(cmd, kW);
        append_u32(cmd, kH);
        append_u32(cmd, 1U);
        for (int i = 0; i < 8; ++i) append_u32(cmd, 0U);
        for (int i = 0; i < 16; ++i) append_u32(cmd, 0U);
        append_u32(cmd, in_tid);
        append_u32(cmd, out_tid);
        append_u32(cmd, 0U);
        append_u32(cmd, 0U);
        expect(gpu.submit_command_stream(vm, cmd) == 0U, "submit 2D compute texture dispatch");

        std::vector<std::byte> dst(static_cast<std::size_t>(out_bpr) * kH);
        expect(static_cast<bool>(vm.read(out_va, dst)), "read compute output 2D texture");
        bool exact = true;
        for (std::uint32_t y = 0U; y < kH && exact; ++y) {
            for (std::uint32_t x = 0U; x < kW; ++x) {
                const int want_r = 255 - static_cast<int>(x * 16U);
                const int want_g = static_cast<int>(y * 16U) / 2;
                const int want_b = static_cast<int>((x + y) * 8U);
                const std::size_t off = static_cast<std::size_t>(y) * out_bpr + static_cast<std::size_t>(x) * 4U;
                const int got_0 = std::to_integer<int>(dst[off + 0U]);
                const int got_1 = std::to_integer<int>(dst[off + 1U]);
                const int got_2 = std::to_integer<int>(dst[off + 2U]);
                const int got_3 = std::to_integer<int>(dst[off + 3U]);
                const int gr = (fmt == GpuPixelFormat::bgra8_unorm) ? got_2 : got_0;
                const int gg = got_1;
                const int gb = (fmt == GpuPixelFormat::bgra8_unorm) ? got_0 : got_2;
                if (std::abs(gr - want_r) > 2 || std::abs(gg - want_g) > 2 ||
                    std::abs(gb - want_b) > 2 || got_3 != 255) {
                    exact = false;
                    break;
                }
            }
        }
        expect(exact,
               enable_hw
                   ? (fmt == GpuPixelFormat::bgra8_unorm ? "hardware D3D11 AIR 2D compute texture BGRA8 exact"
                                                         : "hardware D3D11 AIR 2D compute texture RGBA8 exact")
                   : (fmt == GpuPixelFormat::bgra8_unorm ? "software IR AIR 2D compute texture BGRA8 exact"
                                                         : "software IR AIR 2D compute texture RGBA8 exact"));
    }
}

void test_msl_structured_compute(bool enable_hw) {
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const std::string tag = enable_hw ? "hw-d3d11" : "sw-ir";
    const auto chk = [&](bool cond, const std::string& msg) { expect(cond, msg.c_str()); };

    // 1. 2D Matrix Multiply (GEMM): C = alpha * (A * B) + beta * C with uniform struct, 2D gid, early return, and for-loop!
    static constexpr const char* kGemmMsl = R"(
struct GemmParams {
    uint M;
    uint N;
    uint K;
    float alpha;
    float beta;
};

kernel void gemm_f32(
    device const float* A [[buffer(0)]],
    device const float* B [[buffer(1)]],
    device float* C [[buffer(2)]],
    constant GemmParams& p [[buffer(3)]],
    uint2 gid [[thread_position_in_grid]]) {
    if (gid.x >= p.N || gid.y >= p.M) {
        return;
    }
    float acc = 0.0f;
    for (uint k = 0; k < p.K; ++k) {
        acc += A[gid.y * p.K + k] * B[k * p.N + gid.x];
    }
    uint out_idx = gid.y * p.N + gid.x;
    C[out_idx] = p.alpha * acc + p.beta * C[out_idx];
}
)";
    const auto kid_gemm = gpu.compile_msl_shader(kGemmMsl, "gemm_f32", 0U);
    chk(kid_gemm != 0U, "compile structured MSL GEMM (" + tag + ")");

    // M=3, N=4, K=3; dispatch oversized 4x4 grid to verify early-exit bounds check!
    constexpr std::uint32_t M = 3U, N = 4U, K = 3U;
    const std::array<float, 9> A{1, 2, 3,  4, 5, 6,  -1, 0, 2};
    const std::array<float, 12> B{1, 0, 2, -1,  3, 1, 0, 2,  -2, 4, 1, 1};
    const std::array<float, 12> C_init{1, 2, 3, 4,  5, 6, 7, 8,  9, 10, 11, 12};
    const float alpha = 2.0f, beta = 0.5f;

    std::uint64_t va_a = 0, va_b = 0, va_c = 0;
    const auto ba = gpu.create_buffer(vm, A.size() * 4U, va_a);
    const auto bb = gpu.create_buffer(vm, B.size() * 4U, va_b);
    const auto bc = gpu.create_buffer(vm, C_init.size() * 4U, va_c);
    chk(ba && bb && bc, "allocate GEMM buffers (" + tag + ")");
    expect(static_cast<bool>(vm.write(va_a, std::as_bytes(std::span{A}))), "upload A");
    expect(static_cast<bool>(vm.write(va_b, std::as_bytes(std::span{B}))), "upload B");
    expect(static_cast<bool>(vm.write(va_c, std::as_bytes(std::span{C_init}))), "upload C");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U + 16U);
    append_u32(cmd, kid_gemm);
    append_u32(cmd, 4U); // oversized grid_x > N (tests early return!)
    append_u32(cmd, 4U); // oversized grid_y > M
    append_u32(cmd, 1U);
    append_u32(cmd, ba); append_u32(cmd, bb); append_u32(cmd, bc);
    for (int i = 3; i < 8; ++i) append_u32(cmd, 0U);
    append_u32(cmd, M);
    append_u32(cmd, N);
    append_u32(cmd, K);
    append_f32(cmd, alpha);
    append_f32(cmd, beta);
    for (int i = 5; i < 16; ++i) append_f32(cmd, 0.0f);
    for (int i = 0; i < 4; ++i) append_u32(cmd, 0U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "dispatch GEMM (" + tag + ")");

    std::array<float, 12> C_out{};
    expect(static_cast<bool>(vm.read(va_c, std::as_writable_bytes(std::span{C_out}))), "readback GEMM C");
    bool gemm_ok = true;
    for (std::uint32_t r = 0U; r < M; ++r) {
        for (std::uint32_t c = 0U; c < N; ++c) {
            float dot = 0.0f;
            for (std::uint32_t k = 0U; k < K; ++k) dot += A[r * K + k] * B[k * N + c];
            const float want = alpha * dot + beta * C_init[r * N + c];
            if (std::fabs(C_out[r * N + c] - want) > 1e-4f) gemm_ok = false;
        }
    }
    chk(gemm_ok, "structured MSL GEMM exact (" + tag + ")");

    // 2. 2D Compute Texture Filter (read texture2d + float4 + write texture2d)!
    static constexpr const char* kTexFilterMsl = R"(
kernel void box_invert(
    texture2d<float, access::read> inTex [[texture(0)]],
    texture2d<float, access::write> outTex [[texture(1)]],
    uint2 gid [[thread_position_in_grid]]) {
    float4 c = inTex.read(gid);
    float4 inv = float4(1.0f - c.r, c.g * 0.5f, saturate(c.b + 0.25f), 1.0f);
    outTex.write(inv, gid);
}
)";
    const auto kid_tex = gpu.compile_msl_shader(kTexFilterMsl, "box_invert", 0U);
    chk(kid_tex != 0U, "compile MSL 2D compute texture kernel (" + tag + ")");

    constexpr std::uint32_t kW = 8U, kH = 8U;
    std::uint64_t in_tva = 0, out_tva = 0;
    std::uint32_t in_bpr = 0, out_bpr = 0;
    const auto tin = gpu.create_texture(vm, kW, kH, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, in_tva, in_bpr);
    const auto tout = gpu.create_texture(vm, kW, kH, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, out_tva, out_bpr);
    chk(tin && tout, "create 2D compute textures (" + tag + ")");
    std::vector<std::byte> tsrc(static_cast<std::size_t>(in_bpr) * kH, std::byte{0});
    for (std::uint32_t y = 0U; y < kH; ++y) {
        for (std::uint32_t x = 0U; x < kW; ++x) {
            const std::size_t off = static_cast<std::size_t>(y) * in_bpr + static_cast<std::size_t>(x) * 4U;
            tsrc[off + 0U] = static_cast<std::byte>(x * 32U);
            tsrc[off + 1U] = static_cast<std::byte>(y * 32U);
            tsrc[off + 2U] = static_cast<std::byte>(64U);
            tsrc[off + 3U] = static_cast<std::byte>(255U);
        }
    }
    expect(static_cast<bool>(vm.write(in_tva, tsrc)), "upload compute input texture");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U + 16U);
    append_u32(cmd, kid_tex);
    append_u32(cmd, kW); append_u32(cmd, kH); append_u32(cmd, 1U);
    for (int i = 0; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_f32(cmd, 0.0f);
    append_u32(cmd, tin); append_u32(cmd, tout); append_u32(cmd, 0U); append_u32(cmd, 0U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "dispatch MSL 2D texture filter (" + tag + ")");

    std::vector<std::byte> tdst(static_cast<std::size_t>(out_bpr) * kH, std::byte{0});
    expect(static_cast<bool>(vm.read(out_tva, tdst)), "readback compute output texture");
    bool tex_ok = true;
    for (std::uint32_t y = 0U; y < kH && tex_ok; ++y) {
        for (std::uint32_t x = 0U; x < kW; ++x) {
            const std::size_t off = static_cast<std::size_t>(y) * out_bpr + static_cast<std::size_t>(x) * 4U;
            const int want_r = 255 - static_cast<int>(x * 32U);
            const int want_g = static_cast<int>(y * 32U) / 2;
            const int want_b = 128;
            const int gr = std::to_integer<int>(tdst[off + 0U]);
            const int gg = std::to_integer<int>(tdst[off + 1U]);
            const int gb = std::to_integer<int>(tdst[off + 2U]);
            const int ga = std::to_integer<int>(tdst[off + 3U]);
            if (std::abs(gr - want_r) > 2 || std::abs(gg - want_g) > 2 ||
                std::abs(gb - want_b) > 2 || ga != 255) {
                tex_ok = false;
                break;
            }
        }
    }
    chk(tex_ok, "structured MSL 2D texture read/write exact (" + tag + ")");

    // 3. Integer/Bitwise/While/Break/If-Else + Transcendental ML Activation kernel!
    static constexpr const char* kIntAndMathMsl = R"(
kernel void bit_collatz(
    device const uint* inp [[buffer(0)]],
    device uint* outp [[buffer(1)]],
    uint tid [[thread_position_in_grid]]) {
    uint v = inp[tid];
    uint steps = 0;
    while (v > 1) {
        if ((v & 1) == 0) {
            v = v >> 1;
        } else {
            v = v * 3 + 1;
        }
        steps++;
        if (steps >= 100) {
            break;
        }
    }
    outp[tid] = (steps % 2 == 0) ? (steps ^ 0x10) : (steps + 1000);
}

kernel void ml_activate(
    device const float* x [[buffer(0)]],
    device float* y [[buffer(1)]],
    uint tid [[thread_position_in_grid]]) {
    float v = x[tid];
    float sig = 1.0f / (1.0f + exp(-v));
    float s = mix(sig, smoothstep(0.0f, 2.0f, v), 0.25f);
    y[tid] = s + 0.1f * sin(v) * cos(v);
}
)";
    const auto kid_int = gpu.compile_msl_shader(kIntAndMathMsl, "bit_collatz", 0U);
    const auto kid_math = gpu.compile_msl_shader(kIntAndMathMsl, "ml_activate", 0U);
    chk(kid_int != 0U && kid_math != 0U, "compile integer bitwise + ML activation MSL (" + tag + ")");

    const std::array<std::uint32_t, 4> uin2{3U, 6U, 7U, 16U};
    const std::array<std::uint32_t, 4> uwant{1007U, 24U, 0U, 20U};
    std::uint64_t va_ui = 0, va_uo = 0;
    const auto bui = gpu.create_buffer(vm, uin2.size() * 4U, va_ui);
    const auto buo = gpu.create_buffer(vm, uin2.size() * 4U, va_uo);
    expect(static_cast<bool>(vm.write(va_ui, std::as_bytes(std::span{uin2}))), "upload uint inputs");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U + 16U);
    append_u32(cmd, kid_int);
    append_u32(cmd, 4U); append_u32(cmd, 1U); append_u32(cmd, 1U);
    append_u32(cmd, bui); append_u32(cmd, buo);
    for (int i = 2; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_f32(cmd, 0.0f);
    for (int i = 0; i < 4; ++i) append_u32(cmd, 0U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "dispatch bit_collatz (" + tag + ")");
    std::array<std::uint32_t, 4> uout{};
    expect(static_cast<bool>(vm.read(va_uo, std::as_writable_bytes(std::span{uout}))), "readback bit_collatz");
    chk(uout == uwant, "structured MSL while/if-else/break/bitwise/ternary exact (" + tag + ")");

    const std::array<float, 4> xin{-1.0f, 0.0f, 1.0f, 2.5f};
    std::uint64_t va_xi = 0, va_xo = 0;
    const auto bxi = gpu.create_buffer(vm, xin.size() * 4U, va_xi);
    const auto bxo = gpu.create_buffer(vm, xin.size() * 4U, va_xo);
    expect(static_cast<bool>(vm.write(va_xi, std::as_bytes(std::span{xin}))), "upload math inputs");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8U + 48U + 64U + 16U);
    append_u32(cmd, kid_math);
    append_u32(cmd, 4U); append_u32(cmd, 1U); append_u32(cmd, 1U);
    append_u32(cmd, bxi); append_u32(cmd, bxo);
    for (int i = 2; i < 8; ++i) append_u32(cmd, 0U);
    for (int i = 0; i < 16; ++i) append_f32(cmd, 0.0f);
    for (int i = 0; i < 4; ++i) append_u32(cmd, 0U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "dispatch ml_activate (" + tag + ")");
    std::array<float, 4> xout{};
    expect(static_cast<bool>(vm.read(va_xo, std::as_writable_bytes(std::span{xout}))), "readback ml_activate");
    bool math_ok = true;
    for (std::size_t i = 0U; i < xin.size(); ++i) {
        const float v = xin[i];
        const float sig = 1.0f / (1.0f + std::exp(-v));
        const float t = std::clamp(v / 2.0f, 0.0f, 1.0f);
        const float ss = t * t * (3.0f - 2.0f * t);
        const float want = (sig + (ss - sig) * 0.25f) + 0.1f * std::sin(v) * std::cos(v);
        if (std::fabs(xout[i] - want) > 1e-4f) math_ok = false;
    }
    chk(math_ok, "structured MSL exp/mix/smoothstep/sin/cos exact (" + tag + ")");
}

void test_msl_geometry(bool enable_hw) {
    constexpr const char* shader =
#include "guest/metal_geometry.inc"
    ;
    const auto translated = translate_msl_shader(shader, "surface_vectors", GpuShaderStage::compute);
    expect(translated && !translated->portable_compute_ir.empty() && translated->bound_buffer_mask == 3 &&
           translated->hlsl_source.find("refract(") != std::string::npos &&
           translated->hlsl_source.find("mad(") != std::string::npos, "MSL vector geometry emits IR and HLSL");
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const auto kernel = gpu.compile_msl_shader(shader, "surface_vectors", 0);
    if (!kernel) { expect(false, "compile MSL surface vectors"); return; }
    const std::array rays{-0.8f, 0.5f, 0.8f, 2.0f};
    const std::array<float, 24> expected{
        0.6f, 0.8f, 0.3f, -std::sqrt(0.91f), 3, 2, 1, 1, 0, 1.3125f, 2.5f, 4,
        0.6f, -0.8f, 0, 0, -3, -2, -1, 1, 0, 1.3125f, 2.5f, 4};
    std::uint64_t src = 0, dst = 0;
    const auto input = gpu.create_buffer(vm, sizeof(rays), src);
    const auto output = gpu.create_buffer(vm, sizeof(expected), dst);
    expect(input && output && vm.write(src, std::as_bytes(std::span{rays})), "upload surface ray parameters");
    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8 + 48 + 64);
    append_u32(cmd, kernel);
    append_u32(cmd, 2); append_u32(cmd, 1); append_u32(cmd, 1);
    append_u32(cmd, input); append_u32(cmd, output);
    cmd.resize(8 + 48 + 64);
    std::array<float, 24> actual{};
    expect(gpu.submit_command_stream(vm, cmd) == 0 && vm.read(dst, std::as_writable_bytes(std::span{actual})),
           "dispatch surface ray kernel");
    expect(std::equal(actual.begin(), actual.end(), expected.begin(), [](float a, float b) { return std::fabs(a - b) < 0.0001f; }),
           "reflection, refraction, total internal reflection, facing and four independent interpolation lanes");

    const auto vectors = translate_msl_shader(shader, "vector_buffers", GpuShaderStage::compute);
    const std::array<std::uint8_t, 8> strides{8, 12, 16, 16};
    expect(vectors && !vectors->portable_compute_ir.empty() && vectors->buffer_strides == strides &&
           vectors->hlsl_source.find("padded[tid].value") != std::string::npos, "Metal packed and padded element strides");
    if (enable_hw && translated && vectors) {
        if (const auto backend = create_d3d11_gpu_backend()) {
            expect(backend->compile_compute_hlsl(1, translated->hlsl_source, translated->hlsl_entry) &&
                   backend->compile_compute_hlsl(2, vectors->hlsl_source, vectors->hlsl_entry),
                   "D3D11 compiles geometry and typed vector kernels without fallback");
        }
    }
    const auto vector_kernel = gpu.compile_msl_shader(shader, "vector_buffers", 0);
    const std::array<float, 4> xy{1, 2, 3, 4};
    const std::array<float, 6> rgb{5, 6, 7, 8, 9, 10};
    std::array<float, 9> padded{0, 0, 0, -17, 0, 0, 0, -23, -37};
    std::array<float, 8> rgba{};
    std::uint64_t xy_va{}, rgb_va{}, padded_va{}, rgba_va{};
    const auto bxy = gpu.create_buffer(vm, sizeof(xy), xy_va), brgb = gpu.create_buffer(vm, sizeof(rgb), rgb_va);
    const auto bpad = gpu.create_buffer(vm, sizeof(padded), padded_va), bout = gpu.create_buffer(vm, sizeof(rgba), rgba_va);
    expect(bxy && brgb && bpad && bout && vector_kernel && vm.write(xy_va, std::as_bytes(std::span{xy})) &&
           vm.write(rgb_va, std::as_bytes(std::span{rgb})) && vm.write(padded_va, std::as_bytes(std::span{padded})),
           "initialize vector device buffers");
    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
    append_u32(cmd, 8 + 48 + 64);
    append_u32(cmd, vector_kernel);
    append_u32(cmd, 2); append_u32(cmd, 1); append_u32(cmd, 1);
    for (const auto id : {bxy, brgb, bpad, bout}) append_u32(cmd, id);
    cmd.resize(8 + 48 + 64);
    expect(gpu.submit_command_stream(vm, cmd) == 0 && vm.read(padded_va, std::as_writable_bytes(std::span{padded})) &&
           vm.read(rgba_va, std::as_writable_bytes(std::span{rgba})) &&
           padded == std::array<float, 9>{8, 8, 6, -17, 13, 13, 9, -23, -37} &&
           rgba == std::array<float, 8>{8, 16, 18, 1, 13, 26, 27, 1},
           "vector element loads and compound stores preserve padding and incomplete tail");

    if (enable_hw) return;
    for (const char* expression : {"cross(float2(0.0f),float2(1.0f))", "reflect(float3(1.0f),float2(0.0f))",
             "faceforward(float3(0.0f),float3(0.0f),float2(0.0f))", "refract(float2(0.0f),float2(1.0f),float2(1.0f))",
             "smoothstep(float2(0.0f),float2(1.0f),float4(1.0f))", "fma(float4(0.0f),float3(1.0f),float4(1.0f))"}) {
        const auto bad = std::string("kernel void bad(device float* data [[buffer(0)]]) { data[0] = ") + expression + ".x; }";
        expect(!gpu.compile_msl_shader(bad, "bad", 0), "reject incompatible vector builtin arguments");
    }
}

void test_texture_blits() {
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, false);
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto fmt = GpuPixelFormat::rgba8_unorm;
    constexpr auto bad = 0xe00002c2U;
    std::uint64_t buf_va{}, tex_va{}, other_va{};
    std::uint32_t pitch{}, other_pitch{};
    const auto buf = gpu.create_buffer(vm, page + 16, buf_va);
    const auto tex = gpu.create_texture(vm, 5, 4, fmt, 0, 0, 0, 0, tex_va, pitch);
    const auto other = gpu.create_texture(vm, 5, 4, GpuPixelFormat::bgra8_unorm, 0, 0, 0, 0, other_va, other_pitch);
    expect(tex && other && buf && pitch == 32, "allocate padded texture rows");
    const auto blit = [&](GpuCommandOp op, std::array<std::uint32_t, 8> args) {
        std::vector<std::byte> bytes;
        append_u32(bytes, static_cast<std::uint32_t>(op));
        append_u32(bytes, 40);
        for (auto value : args) append_u32(bytes, value);
        return gpu.submit_command_stream(vm, bytes);
    };
    constexpr auto upload = GpuCommandOp::blit_copy_buffer_to_texture;
    constexpr auto download = GpuCommandOp::blit_copy_texture_to_buffer;
    constexpr auto copy = GpuCommandOp::blit_copy_texture;
    std::array<std::byte, 64> input{}, output{};
    for (unsigned i = 0; i < input.size(); ++i) input[i] = static_cast<std::byte>(i + 1);
    expect(vm.write(buf_va, input) && !blit(upload, {buf, tex, 4, 16, 2, 0, 3, 3}) &&
           !blit(copy, {tex, tex, 2, 0, 2, 1, 3, 3}) && !blit(download, {buf, tex, 80, 20, 2, 1, 3, 3}) &&
           vm.read(buf_va + 80, output), "blit three rows with overlapping texture regions");
    for (std::size_t i = 0; i < output.size(); ++i) {
        const auto expected = i / 20 < 3 && i % 20 < 12 ? input[4 + 16 * (i / 20) + i % 20] : std::byte{};
        expect(output[i] == expected, "overlap uses source snapshot and preserves row gaps");
    }
    expect(blit(upload, {buf, tex, 0, 8, 1, 0, 3, 2}) == bad &&
           blit(upload, {buf, tex, 0, 16, UINT32_MAX, 1, 2, 2}) == bad &&
           blit(download, {buf, tex, 0, 16, 1, UINT32_MAX, 2, 2}) == bad &&
           blit(download, {buf, tex, 0, UINT32_MAX, 0, 0, 1, 2}) == bad &&
           blit(download, {buf, tex, page + 8, 16, 0, 0, 3, 1}) == bad &&
           blit(copy, {tex, other, 0, 0, 0, 0, 1, 1}) == bad && blit(copy, {tex, tex, 0, 0, 4, 3, 2, 1}) == bad,
           "reject short pitch, overflowing extents, padded allocation tail and incompatible destination");
    std::array<std::byte, 16> sentinel{};
    sentinel.fill(std::byte{0xa7});
    std::array<std::byte, 16> after{};
    expect(vm.write(buf_va + page - 16, sentinel) && vm.protect_range(buf_va + page, page, Protection::read) &&
           blit(download, {buf, tex, page - 16, 16, 2, 1, 3, 2}) == bad &&
           vm.read(buf_va + page - 16, after) && after == sentinel, "a fault on the last row prevents earlier writes");
    expect(!gpu.create_texture(vm, 5, 4, fmt, 1, tex_va, 16, 128, other_va, other_pitch) &&
           !gpu.create_texture(vm, 5, 4, fmt, 1, tex_va, pitch, 127, other_va, other_pitch),
           "IOSurface pitch and allocation must cover the declared texture");
}

void test_compute_buffer_offsets(bool enable_hw) {
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    constexpr auto shader = R"(
        kernel void subranges(device const float2* src [[buffer(0)]], device float2* dst [[buffer(1)]],
                              uint i [[thread_position_in_grid]]) {
            dst[i] = src[i].yx + float2(1.0f, 2.0f);
        }
        kernel void overlap(device uint* later [[buffer(0)]], device uint* earlier [[buffer(1)]],
                            device uint* result [[buffer(2)]], uint i [[thread_position_in_grid]]) {
            later[i] = 37;
            earlier[i + 2] += 6;
            result[i] = later[i];
        }
    )";
    const auto subranges = gpu.compile_msl_shader(shader, "subranges", 0);
    const auto overlap = gpu.compile_msl_shader(shader, "overlap", 0);
    std::uint64_t va{}, vb{};
    const auto a = gpu.create_buffer(vm, 40, va), b = gpu.create_buffer(vm, 40, vb);
    const std::array<float, 10> values{-1, -2, 3, 4, 5, 6, -3, -4, -5, -6};
    expect(a && b && subranges && overlap && vm.write(va, std::as_bytes(std::span{values})) &&
           vm.write(vb, std::as_bytes(std::span{values})), "initialize offset dispatch buffers");
    const auto command = [](std::uint32_t kernel, std::array<std::uint32_t, 3> ids,
                            std::array<std::uint64_t, 3> offsets, std::array<std::uint32_t, 3> grid) {
        std::vector<std::byte> bytes;
        append_u32(bytes, static_cast<std::uint32_t>(GpuCommandOp::compute_dispatch));
        append_u32(bytes, 200);
        append_u32(bytes, kernel);
        for (auto n : grid) append_u32(bytes, n);
        for (auto id : ids) append_u32(bytes, id);
        bytes.resize(136);
        for (auto offset : offsets) append_u64(bytes, offset);
        bytes.resize(200);
        return bytes;
    };
    std::array<float, 10> result{};
    const auto valid = command(subranges, {a, b, 0}, {8, 16, 0}, {2, 1, 1});
    expect(!gpu.submit_command_stream(vm, valid) && vm.read(vb, std::as_writable_bytes(std::span{result})) &&
           result == std::array<float, 10>{-1, -2, 3, 4, 5, 5, 7, 7, -5, -6},
           "nonzero float2 source and destination offsets preserve both sentinels");
    const auto saved = result;
    for (const auto& offsets : std::array<std::array<std::uint64_t, 3>, 5>{{
             {4, 8, 0}, {0, 40, 0}, {0, 1ULL << 32, 0}, {0, UINT64_MAX, 0}, {0, 0, 4}}}) {
        expect(gpu.submit_command_stream(vm, command(subranges, {a, b, 0}, offsets, {2, 1, 1})) == 0xe00002c2U,
               "reject misaligned, unbound, past-end and oversized offsets");
    }
    auto short_cmd = valid;
    short_cmd.resize(196);
    short_cmd[4] = std::byte{196};
    expect(gpu.submit_command_stream(vm, short_cmd) == 0xe00002c2U &&
           gpu.submit_command_stream(vm, command(subranges, {a, b, 0}, {}, {1U << 30, 1U << 30, 16})) == 0xe00002c2U &&
           vm.read(vb, std::as_writable_bytes(std::span{result})) && result == saved,
           "partial offset records and overflowing grids fail before writes");
    std::array<std::uint32_t, 10> words{};
    expect(!gpu.submit_command_stream(vm, command(overlap, {a, a, a}, {12, 4, 28}, {1, 1, 1})) &&
           vm.read(va, std::as_writable_bytes(std::span{words})) && words[3] == 43 && words[7] == 43 &&
           words[0] == std::bit_cast<std::uint32_t>(values[0]) && words[9] == std::bit_cast<std::uint32_t>(values[9]),
           "overlapping uint bindings see updated bytes and commit once in any slot order");
}

void test_msl_custom_vertex_fragment(bool enable_hw) {
    GuestAddressSpace vm;
    HostGpuDevice gpu({}, enable_hw);
    const std::string tag = enable_hw ? "hw-d3d11" : "sw-ir";
    const auto chk = [&](bool cond, const std::string& msg) { expect(cond, msg.c_str()); };

    // 1. Custom struct-returning vertex shader (explicit mvp * pos + BGR channel swap)
    //    + procedural SDF circle fragment shader (FragIn [[stage_in]], distance, smoothstep, mix, .rgb swizzle)!
    static constexpr const char* kSdfMsl = R"(
struct VSOut {
    float4 position [[position]];
    float4 color;
    float2 uv;
};

vertex VSOut swap_vs(float4 pos, float4 col, float2 uv, constant float4x4& mvp) {
    VSOut o;
    o.position = mvp * pos;
    o.color = float4(col.b, col.g, col.r, col.a);
    o.uv = uv;
    return o;
}

struct FragIn {
    float4 position [[position]];
    float4 color;
    float2 uv;
};

fragment float4 sdf_circle_fs(FragIn in [[stage_in]], constant float4& tint [[buffer(0)]]) {
    float d = distance(in.uv, float2(0.5f, 0.5f));
    float mask = 1.0f - smoothstep(0.28f, 0.32f, d);
    float3 bg = float3(0.1f, 0.2f, 0.8f);
    float3 fg = in.color.rgb * tint.rgb;
    float3 rgb = mix(bg, fg, mask);
    return float4(rgb, 1.0f);
}
)";
    const auto vs_id = gpu.compile_msl_shader(kSdfMsl, "swap_vs", 1U);
    const auto ps_id = gpu.compile_msl_shader(kSdfMsl, "sdf_circle_fs", 2U);
    chk(vs_id != 0U && ps_id != 0U, "compile custom MSL struct VS + procedural SDF FS (" + tag + ")");
    const auto pipe_id = gpu.create_render_pipeline(vs_id, ps_id, 0U);
    chk(pipe_id != 0U, "link custom MSL VS+FS render pipeline (" + tag + ")");

    std::uint64_t tva = 0U;
    std::uint32_t tbpr = 0U;
    const auto tid = gpu.create_texture(vm, 64U, 64U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, tva, tbpr);
    chk(tid != 0U, "create 64x64 target texture (" + tag + ")");

    // Vertex color is (R=0.0, G=0.5, B=1.0, A=1.0) -> swap_vs turns it into (R=1.0, G=0.5, B=0.0, A=1.0)!
    // Combined with tint=(0.8, 1.0, 1.0, 1.0): center circle pixel = (0.8, 0.5, 0.0, 1.0) -> (204, 128, 0, 255)!
    // Corner pixel (d > 0.32, mask == 0): bg = (0.1, 0.2, 0.8, 1.0) -> (26, 51, 204, 255)!
    struct V { float x, y, z, w, r, g, b, a, u, v; };
    const std::array<V, 6> quad{{
        {-1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 0.0f},
        { 1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f,  1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 0.0f},
        { 1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  1.0f, 1.0f},
        {-1.0f, -1.0f, 0.2f, 1.0f,  0.0f, 0.5f, 1.0f, 1.0f,  0.0f, 1.0f},
    }};
    std::uint64_t vb_va = 0U;
    const auto vb = gpu.create_buffer(vm, sizeof(quad), vb_va);
    expect(static_cast<bool>(vm.write(vb_va, std::as_bytes(std::span{quad}))), "upload quad vb");

    std::vector<std::byte> cmd;
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe_id);
    append_u32(cmd, 0U);
    append_u32(cmd, 0U);
    append_f32(cmd, 0.8f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, 40U);
    append_u32(cmd, 0U);
    append_u32(cmd, 6U);
    append_u32(cmd, 0U);
    append_u32(cmd, 0U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "draw custom MSL VS+SDF FS (" + tag + ")");

    std::vector<std::byte> fb(static_cast<std::size_t>(tbpr) * 64U);
    expect(static_cast<bool>(vm.read(tva, fb)), "readback SDF render target");
    const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
        const std::size_t o = static_cast<std::size_t>(y) * tbpr + static_cast<std::size_t>(x) * 4U;
        return std::array<int, 4>{
            std::to_integer<int>(fb[o + 0U]), std::to_integer<int>(fb[o + 1U]),
            std::to_integer<int>(fb[o + 2U]), std::to_integer<int>(fb[o + 3U])};
    };
    const auto center = px_at(32U, 32U);
    const auto corner = px_at(2U, 2U);
    chk(std::abs(center[0] - 204) <= 3 && std::abs(center[1] - 128) <= 3 &&
        std::abs(center[2] - 0) <= 3 && center[3] == 255,
        "custom MSL VS swap + SDF FS center pixel exact (" + tag + ")");
    chk(std::abs(corner[0] - 26) <= 3 && std::abs(corner[1] - 51) <= 3 &&
        std::abs(corner[2] - 204) <= 3 && corner[3] == 255,
        "custom MSL SDF FS background corner pixel exact (" + tag + ")");

    // 2. Custom textured luminance/color-grading fragment shader using tex.sample + dot + mix!
    static constexpr const char* kGradeMsl = R"(
vertex float4 pass_vs(float4 pos, float4 col, float2 uv) {
    return pos;
}
fragment float4 luma_grade_fs(texture2d<float> tex, sampler samp, float4 col, float2 uv, constant float4& tint) {
    float4 s = tex.sample(samp, uv);
    float luma = dot(s.rgb, float3(0.25f, 0.5f, 0.25f));
    float3 graded = mix(s.rgb, float3(luma), tint.x);
    return float4(graded, 1.0f);
}
)";
    const auto vs2 = gpu.compile_msl_shader(kGradeMsl, "pass_vs", 1U);
    const auto ps2 = gpu.compile_msl_shader(kGradeMsl, "luma_grade_fs", 2U);
    const auto pipe2 = gpu.create_render_pipeline(vs2, ps2, 0U);
    chk(pipe2 != 0U, "link textured luma-grade pipeline (" + tag + ")");

    std::uint64_t sva = 0U;
    std::uint32_t sbpr = 0U;
    const auto stid = gpu.create_texture(vm, 4U, 4U, GpuPixelFormat::rgba8_unorm, 0U, 0U, 0U, 0U, sva, sbpr);
    std::vector<std::byte> solid(static_cast<std::size_t>(sbpr) * 4U, std::byte{0});
    for (std::uint32_t y = 0U; y < 4U; ++y) {
        for (std::uint32_t x = 0U; x < 4U; ++x) {
            const std::size_t o = static_cast<std::size_t>(y) * sbpr + static_cast<std::size_t>(x) * 4U;
            solid[o + 0U] = std::byte{200}; // R = 0.784
            solid[o + 1U] = std::byte{100}; // G = 0.392
            solid[o + 2U] = std::byte{40};  // B = 0.157 -> luma = 0.25*200+0.5*100+0.25*40 = 110
            solid[o + 3U] = std::byte{255};
        }
    }
    expect(static_cast<bool>(vm.write(sva, solid)), "upload solid source texture");

    cmd.clear();
    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_begin_pass));
    append_u32(cmd, 8U + 32U);
    append_u32(cmd, tid);
    append_u32(cmd, static_cast<std::uint32_t>(GpuLoadAction::clear));
    append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f);
    append_u32(cmd, 0U); append_f32(cmd, 1.0f);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_set_fragment_state));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, pipe2);
    append_u32(cmd, stid);
    append_u32(cmd, 0U);
    append_f32(cmd, 1.0f); append_f32(cmd, 0.0f); append_f32(cmd, 0.0f); append_f32(cmd, 1.0f); // tint.x = 1.0 -> full luma

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_draw_primitives));
    append_u32(cmd, 8U + 28U);
    append_u32(cmd, static_cast<std::uint32_t>(GpuPrimitiveType::triangle));
    append_u32(cmd, vb);
    append_u32(cmd, 40U);
    append_u32(cmd, 0U);
    append_u32(cmd, 6U);
    append_u32(cmd, 0U);
    append_u32(cmd, 0U);

    append_u32(cmd, static_cast<std::uint32_t>(GpuCommandOp::render_end_pass));
    append_u32(cmd, 8U);
    chk(gpu.submit_command_stream(vm, cmd) == 0U, "draw textured luma-grade FS (" + tag + ")");
    expect(static_cast<bool>(vm.read(tva, fb)), "readback luma-grade target");
    const auto gpx = px_at(32U, 32U);
    chk(std::abs(gpx[0] - 110) <= 3 && std::abs(gpx[1] - 110) <= 3 &&
        std::abs(gpx[2] - 110) <= 3 && gpx[3] == 255,
        "custom MSL textured dot/mix luma-grade exact (" + tag + ")");
}

} // namespace

int main() {
    test_host_gpu_blit_compute_and_render(false); // Portable software reference + MSL->IR
    test_host_gpu_blit_compute_and_render(true);  // Hardware D3D11 + MSL->HLSL->DXBC (when available)
    test_msl_structured_compute(false);           // Structured MSL (GEMM/loops/textures/bitwise/math) -> Portable IR
    test_msl_structured_compute(true);            // Structured MSL (GEMM/loops/textures/bitwise/math) -> D3D11 HLSL DXBC
    test_msl_geometry(false);
    test_msl_geometry(true);
    test_compute_buffer_offsets(false);
    test_compute_buffer_offsets(true);
    test_texture_blits();
    test_msl_custom_vertex_fragment(false);       // Custom MSL VS + procedural/textured FS -> Portable IR
    test_msl_custom_vertex_fragment(true);        // Custom MSL VS + procedural/textured FS -> D3D11 HLSL DXBC
    test_metallib_and_air_bitcode(false);         // Portable software reference + MTLB/AIR->IR
    test_metallib_and_air_bitcode(true);          // Hardware D3D11 + MTLB/AIR->HLSL->DXBC (when available)
    test_textured_indexed_blended_render(false);  // Portable software reference textured/indexed/blended
    test_textured_indexed_blended_render(true);   // Hardware D3D11 custom VS+PS textured/indexed/blended
    test_metallib_vertex_fragment_pipeline(false);// Portable software reference AIR .metallib VS+PS
    test_metallib_vertex_fragment_pipeline(true); // Hardware D3D11 AIR .metallib VS+PS DXBC
    test_metallib_vec4_simd(false);               // Portable software reference AIR <4 x float> SIMD
    test_metallib_vec4_simd(true);                // Hardware D3D11 AIR <4 x float> SIMD DXBC
    test_metallib_textured_and_math(false);       // Portable software reference AIR 2D texture + math intrinsics
    test_metallib_textured_and_math(true);        // Hardware D3D11 AIR 2D texture + math intrinsics DXBC
    test_metallib_control_flow_loops(false);      // Portable software reference AIR multi-block CFG/loops/PHIs
    test_metallib_control_flow_loops(true);       // Hardware D3D11 AIR multi-block CFG/loops/PHIs DXBC
    test_metallib_compute_2d_textures(false);     // Portable software reference AIR 2D compute texture read/write
    test_metallib_compute_2d_textures(true);      // Hardware D3D11 AIR 2D compute texture read/write DXBC
    test_iokit_accelerator_property_and_csrctl();
    if (g_failures != 0) return 1;
    std::cout << "host gpu translation tests passed\n";
    return 0;
}
