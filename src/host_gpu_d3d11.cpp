#include "macosarm/host_gpu_d3d11.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <utility>

namespace macosarm {
namespace {

template <typename Fn>
[[nodiscard]] Fn load_proc(HMODULE mod, const char* name) noexcept {
    if (!mod) return nullptr;
    const FARPROC raw = ::GetProcAddress(mod, name);
    Fn fn = nullptr;
    if (raw != nullptr) std::memcpy(&fn, &raw, sizeof(fn));
    return fn;
}

template <typename T>
void safe_release(T*& p) noexcept {
    if (p != nullptr) {
        p->Release();
        p = nullptr;
    }
}

[[nodiscard]] std::string wide_to_utf8(const wchar_t* wide) {
    if (!wide || wide[0] == L'\0') return {};
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<std::size_t>(needed - 1), '\0');
    (void)::WideCharToMultiByte(CP_UTF8, 0, wide, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

using FnCreateDXGIFactory1 = HRESULT(WINAPI*)(REFIID, void**);
using FnD3D11CreateDevice = HRESULT(WINAPI*)(
    IDXGIAdapter*, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL*, UINT, UINT,
    ID3D11Device**, D3D_FEATURE_LEVEL*, ID3D11DeviceContext**);
using FnD3DCompile = HRESULT(WINAPI*)(
    LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO*, ID3DInclude*,
    LPCSTR, LPCSTR, UINT, UINT, ID3DBlob**, ID3DBlob**);

class D3D11GpuBackend final : public HostGpuHardwareBackend {
public:
    D3D11GpuBackend() = default;
    ~D3D11GpuBackend() override { shutdown(); }

    [[nodiscard]] bool init() {
        dxgi_dll_ = ::LoadLibraryW(L"dxgi.dll");
        d3d11_dll_ = ::LoadLibraryW(L"d3d11.dll");
        compiler_dll_ = ::LoadLibraryW(L"d3dcompiler_47.dll");
        if (!d3d11_dll_ || !compiler_dll_) return false;

        auto fn_create_device = load_proc<FnD3D11CreateDevice>(d3d11_dll_, "D3D11CreateDevice");
        d3d_compile_ = load_proc<FnD3DCompile>(compiler_dll_, "D3DCompile");
        if (!fn_create_device || !d3d_compile_) return false;

        IDXGIAdapter1* chosen_adapter = nullptr;
        if (auto fn_dxgi = load_proc<FnCreateDXGIFactory1>(dxgi_dll_, "CreateDXGIFactory1")) {
            IDXGIFactory1* factory = nullptr;
            if (SUCCEEDED(fn_dxgi(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory))) && factory) {
                IDXGIAdapter1* best_hw = nullptr;
                SIZE_T best_vram = 0;
                for (UINT i = 0; ; ++i) {
                    IDXGIAdapter1* cand = nullptr;
                    if (factory->EnumAdapters1(i, &cand) == DXGI_ERROR_NOT_FOUND) break;
                    if (!cand) continue;
                    DXGI_ADAPTER_DESC1 desc{};
                    if (SUCCEEDED(cand->GetDesc1(&desc))) {
                        const bool is_sw = (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0U;
                        if (!is_sw && (!best_hw || desc.DedicatedVideoMemory > best_vram)) {
                            safe_release(best_hw);
                            best_hw = cand;
                            best_vram = desc.DedicatedVideoMemory;
                            cand = nullptr;
                        }
                    }
                    safe_release(cand);
                }
                chosen_adapter = best_hw;
                safe_release(factory);
            }
        }

        const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
        D3D_FEATURE_LEVEL got_level{};
        HRESULT hr = E_FAIL;
        if (chosen_adapter) {
            DXGI_ADAPTER_DESC1 desc{};
            if (SUCCEEDED(chosen_adapter->GetDesc1(&desc))) {
                adapter_name_ = wide_to_utf8(desc.Description);
                vram_bytes_ = static_cast<std::uint64_t>(desc.DedicatedVideoMemory);
            }
            hr = fn_create_device(chosen_adapter, D3D_DRIVER_TYPE_UNKNOWN, nullptr, 0U,
                                  levels, 2U, D3D11_SDK_VERSION, &device_, &got_level, &ctx_);
            is_hw_ = SUCCEEDED(hr);
            safe_release(chosen_adapter);
        }
        if (FAILED(hr) || !device_ || !ctx_) {
            hr = fn_create_device(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0U,
                                  levels, 2U, D3D11_SDK_VERSION, &device_, &got_level, &ctx_);
            if (FAILED(hr) || !device_ || !ctx_) return false;
            adapter_name_ = "Microsoft WARP D3D11";
            vram_bytes_ = 256ULL * 1024ULL * 1024ULL;
            is_hw_ = false;
        }
        if (adapter_name_.empty()) adapter_name_ = "Direct3D 11 GPU";
        return init_default_render_pipeline();
    }

    std::string device_name() const override {
        return "mac-os-arm GPU (D3D11: " + adapter_name_ + ")";
    }
    std::uint64_t dedicated_video_memory() const noexcept override {
        return vram_bytes_ ? vram_bytes_ : (256ULL * 1024ULL * 1024ULL);
    }
    bool is_hardware_adapter() const noexcept override { return is_hw_; }

    bool compile_compute_hlsl(
        std::uint32_t kernel_id, std::string_view hlsl_source, std::string_view entry_name) override {
        if (!device_ || !d3d_compile_ || hlsl_source.empty() || entry_name.empty()) return false;
        ID3DBlob* bytecode = nullptr;
        ID3DBlob* errors = nullptr;
        const std::string entry(entry_name);
        const HRESULT hr = d3d_compile_(
            hlsl_source.data(), hlsl_source.size(), "msl_translated.hlsl",
            nullptr, nullptr, entry.c_str(), "cs_5_0",
            D3DCOMPILE_OPTIMIZATION_LEVEL1, 0U, &bytecode, &errors);
        safe_release(errors);
        if (FAILED(hr) || !bytecode) {
            safe_release(bytecode);
            return false;
        }
        ID3D11ComputeShader* cs = nullptr;
        const HRESULT chr = device_->CreateComputeShader(
            bytecode->GetBufferPointer(), bytecode->GetBufferSize(), nullptr, &cs);
        safe_release(bytecode);
        if (FAILED(chr) || !cs) return false;
        if (auto it = compute_shaders_.find(kernel_id); it != compute_shaders_.end()) {
            safe_release(it->second);
        }
        compute_shaders_[kernel_id] = cs;
        return true;
    }

    bool compile_render_pipeline(
        std::uint32_t pipeline_id,
        std::string_view vs_hlsl, std::string_view vs_entry,
        std::string_view ps_hlsl, std::string_view ps_entry) override {
        if (!device_ || !d3d_compile_ || vs_hlsl.empty() || ps_hlsl.empty()) return false;
        ID3DBlob* vs_blob = nullptr;
        ID3DBlob* ps_blob = nullptr;
        ID3DBlob* err = nullptr;
        const std::string vse(vs_entry.empty() ? "VSMain" : vs_entry);
        const std::string pse(ps_entry.empty() ? "PSMain" : ps_entry);
        if (FAILED(d3d_compile_(vs_hlsl.data(), vs_hlsl.size(), "custom_vs.hlsl", nullptr, nullptr,
                                vse.c_str(), "vs_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL1, 0U, &vs_blob, &err))) {
            safe_release(err);
            return false;
        }
        safe_release(err);
        if (FAILED(d3d_compile_(ps_hlsl.data(), ps_hlsl.size(), "custom_ps.hlsl", nullptr, nullptr,
                                pse.c_str(), "ps_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL1, 0U, &ps_blob, &err))) {
            safe_release(err);
            safe_release(vs_blob);
            return false;
        }
        safe_release(err);
        ID3D11VertexShader* vs = nullptr;
        ID3D11PixelShader* ps = nullptr;
        const bool ok =
            SUCCEEDED(device_->CreateVertexShader(vs_blob->GetBufferPointer(), vs_blob->GetBufferSize(), nullptr, &vs)) &&
            SUCCEEDED(device_->CreatePixelShader(ps_blob->GetBufferPointer(), ps_blob->GetBufferSize(), nullptr, &ps));
        safe_release(vs_blob);
        safe_release(ps_blob);
        if (!ok) {
            safe_release(vs);
            safe_release(ps);
            return false;
        }
        if (auto it = render_pipelines_.find(pipeline_id); it != render_pipelines_.end()) {
            safe_release(it->second.vs);
            safe_release(it->second.ps);
        }
        render_pipelines_[pipeline_id] = CustomRenderPipeline{vs, ps};
        return true;
    }

    bool dispatch_compute(
        std::uint32_t kernel_id,
        std::array<std::vector<std::byte>*, 8> buffers,
        std::span<const std::uint8_t, 8> buffer_strides,
        std::array<GpuComputeTextureBinding, 4> textures,
        std::span<const float, 16> uniforms,
        std::uint32_t grid_x, std::uint32_t grid_y, std::uint32_t grid_z) override {
        const auto sit = compute_shaders_.find(kernel_id);
        if (sit == compute_shaders_.end() || !sit->second || !device_ || !ctx_) return false;
        if (grid_x == 0U || grid_y == 0U || grid_z == 0U) return true;

        std::array<ID3D11Buffer*, 8> gpu_bufs{};
        std::array<UINT, 8> byte_lengths{};
        std::array<ID3D11UnorderedAccessView*, 8> uavs{};
        std::array<ID3D11Texture2D*, 4> gpu_texs{};
        std::array<ID3D11ShaderResourceView*, 4> tex_srvs{};
        std::array<std::vector<std::byte>, 4> tex_rgba_stage{};
        bool ok = true;

        for (std::size_t i = 0U; i < 8U; ++i) {
            auto* host_vec = buffers[i];
            if (!host_vec || host_vec->size() < 4U) continue;
            const UINT stride = buffer_strides[i] ? buffer_strides[i] : 4U;
            const UINT byte_len = static_cast<UINT>(host_vec->size() / stride * stride);
            if (!byte_len) continue;
            byte_lengths[i] = byte_len;
            D3D11_BUFFER_DESC bd{};
            bd.ByteWidth = byte_len;
            bd.Usage = D3D11_USAGE_DEFAULT;
            bd.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
            bd.MiscFlags = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
            bd.StructureByteStride = stride;
            D3D11_SUBRESOURCE_DATA init{};
            init.pSysMem = host_vec->data();
            if (FAILED(device_->CreateBuffer(&bd, &init, &gpu_bufs[i]))) { ok = false; break; }

            D3D11_UNORDERED_ACCESS_VIEW_DESC ud{};
            ud.Format = DXGI_FORMAT_UNKNOWN;
            ud.ViewDimension = D3D11_UAV_DIMENSION_BUFFER;
            ud.Buffer.FirstElement = 0U;
            ud.Buffer.NumElements = byte_len / stride;
            if (FAILED(device_->CreateUnorderedAccessView(gpu_bufs[i], &ud, &uavs[i]))) { ok = false; break; }
        }

        // Bind compute 2D textures: read-only -> SRV t0..t3, writable -> UAV u4..u7 (RGBA8_UNORM).
        for (std::size_t i = 0U; i < 4U && ok; ++i) {
            const auto& tb = textures[i];
            if (!tb.pixels || tb.width == 0U || tb.height == 0U || tb.bytes_per_row < tb.width * 4U) continue;
            if (tb.writable && uavs[4U + i] != nullptr) { ok = false; break; }
            const std::uint32_t tight_bpr = tb.width * 4U;
            tex_rgba_stage[i].resize(static_cast<std::size_t>(tight_bpr) * tb.height);
            const bool swap_rb = (tb.format == GpuPixelFormat::bgra8_unorm);
            for (std::uint32_t y = 0U; y < tb.height; ++y) {
                const std::size_t src_row = static_cast<std::size_t>(y) * tb.bytes_per_row;
                const std::size_t dst_row = static_cast<std::size_t>(y) * tight_bpr;
                if (src_row + tight_bpr > tb.pixels->size()) break;
                if (!swap_rb) {
                    std::memcpy(tex_rgba_stage[i].data() + dst_row, tb.pixels->data() + src_row, tight_bpr);
                } else {
                    for (std::uint32_t x = 0U; x < tb.width; ++x) {
                        const std::size_t s = src_row + static_cast<std::size_t>(x) * 4U;
                        const std::size_t d = dst_row + static_cast<std::size_t>(x) * 4U;
                        tex_rgba_stage[i][d + 0U] = (*tb.pixels)[s + 2U];
                        tex_rgba_stage[i][d + 1U] = (*tb.pixels)[s + 1U];
                        tex_rgba_stage[i][d + 2U] = (*tb.pixels)[s + 0U];
                        tex_rgba_stage[i][d + 3U] = (*tb.pixels)[s + 3U];
                    }
                }
            }
            D3D11_TEXTURE2D_DESC td{};
            td.Width = tb.width;
            td.Height = tb.height;
            td.MipLevels = 1U;
            td.ArraySize = 1U;
            td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
            td.SampleDesc.Count = 1U;
            td.Usage = D3D11_USAGE_DEFAULT;
            td.BindFlags = tb.writable ? D3D11_BIND_UNORDERED_ACCESS : D3D11_BIND_SHADER_RESOURCE;
            D3D11_SUBRESOURCE_DATA tinit{};
            tinit.pSysMem = tex_rgba_stage[i].data();
            tinit.SysMemPitch = tight_bpr;
            if (FAILED(device_->CreateTexture2D(&td, &tinit, &gpu_texs[i]))) { ok = false; break; }
            if (tb.writable) {
                D3D11_UNORDERED_ACCESS_VIEW_DESC ud{};
                ud.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
                ud.ViewDimension = D3D11_UAV_DIMENSION_TEXTURE2D;
                ud.Texture2D.MipSlice = 0U;
                if (FAILED(device_->CreateUnorderedAccessView(gpu_texs[i], &ud, &uavs[4U + i]))) { ok = false; break; }
            } else {
                D3D11_SHADER_RESOURCE_VIEW_DESC sd{};
                sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
                sd.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
                sd.Texture2D.MipLevels = 1U;
                if (FAILED(device_->CreateShaderResourceView(gpu_texs[i], &sd, &tex_srvs[i]))) { ok = false; break; }
            }
        }

        // Uniform cbuffer (80 bytes: 16 floats + 4 uints grid dims).
        struct alignas(16) ComputeCb {
            float u[16];
            std::uint32_t grid[4];
        } cb_data{};
        std::copy(uniforms.begin(), uniforms.end(), cb_data.u);
        cb_data.grid[0] = grid_x;
        cb_data.grid[1] = grid_y;
        cb_data.grid[2] = grid_z;
        cb_data.grid[3] = 0U;

        ID3D11Buffer* cbuf = nullptr;
        if (ok) {
            D3D11_BUFFER_DESC cbd{};
            cbd.ByteWidth = sizeof(cb_data);
            cbd.Usage = D3D11_USAGE_IMMUTABLE;
            cbd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
            D3D11_SUBRESOURCE_DATA cinit{};
            cinit.pSysMem = &cb_data;
            if (FAILED(device_->CreateBuffer(&cbd, &cinit, &cbuf))) ok = false;
        }

        if (ok) {
            ctx_->CSSetShader(sit->second, nullptr, 0U);
            ctx_->CSSetConstantBuffers(0U, 1U, &cbuf);
            ctx_->CSSetShaderResources(0U, 4U, tex_srvs.data());
            ctx_->CSSetUnorderedAccessViews(0U, 8U, uavs.data(), nullptr);
            ctx_->Dispatch(grid_x, grid_y, grid_z);

            std::array<ID3D11UnorderedAccessView*, 8> null_uavs{};
            std::array<ID3D11ShaderResourceView*, 4> null_srvs{};
            ctx_->CSSetUnorderedAccessViews(0U, 8U, null_uavs.data(), nullptr);
            ctx_->CSSetShaderResources(0U, 4U, null_srvs.data());
            ID3D11Buffer* null_cb = nullptr;
            ctx_->CSSetConstantBuffers(0U, 1U, &null_cb);
            ctx_->CSSetShader(nullptr, nullptr, 0U);

            // Read back all bound buffers to host vectors via staging buffers.
            for (std::size_t i = 0U; i < 8U && ok; ++i) {
                if (!gpu_bufs[i] || !buffers[i]) continue;
                const UINT byte_len = byte_lengths[i];
                D3D11_BUFFER_DESC sd{};
                sd.ByteWidth = byte_len;
                sd.Usage = D3D11_USAGE_STAGING;
                sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                ID3D11Buffer* staging = nullptr;
                if (FAILED(device_->CreateBuffer(&sd, nullptr, &staging))) { ok = false; break; }
                ctx_->CopyResource(staging, gpu_bufs[i]);
                D3D11_MAPPED_SUBRESOURCE mapped{};
                if (SUCCEEDED(ctx_->Map(staging, 0U, D3D11_MAP_READ, 0U, &mapped)) && mapped.pData) {
                    std::memcpy(buffers[i]->data(), mapped.pData, byte_len);
                    ctx_->Unmap(staging, 0U);
                } else {
                    ok = false;
                }
                safe_release(staging);
            }

            // Read back writable compute textures via staging textures.
            for (std::size_t i = 0U; i < 4U && ok; ++i) {
                const auto& tb = textures[i];
                if (!tb.writable || !gpu_texs[i] || !tb.pixels) continue;
                D3D11_TEXTURE2D_DESC sd{};
                sd.Width = tb.width;
                sd.Height = tb.height;
                sd.MipLevels = 1U;
                sd.ArraySize = 1U;
                sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
                sd.SampleDesc.Count = 1U;
                sd.Usage = D3D11_USAGE_STAGING;
                sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                ID3D11Texture2D* staging = nullptr;
                if (FAILED(device_->CreateTexture2D(&sd, nullptr, &staging))) { ok = false; break; }
                ctx_->CopyResource(staging, gpu_texs[i]);
                D3D11_MAPPED_SUBRESOURCE mapped{};
                if (SUCCEEDED(ctx_->Map(staging, 0U, D3D11_MAP_READ, 0U, &mapped)) && mapped.pData) {
                    const auto* src_base = static_cast<const std::byte*>(mapped.pData);
                    const bool swap_rb = (tb.format == GpuPixelFormat::bgra8_unorm);
                    const std::uint32_t tight_bpr = tb.width * 4U;
                    for (std::uint32_t y = 0U; y < tb.height; ++y) {
                        const std::size_t src_row = static_cast<std::size_t>(y) * mapped.RowPitch;
                        const std::size_t dst_row = static_cast<std::size_t>(y) * tb.bytes_per_row;
                        if (dst_row + tight_bpr > tb.pixels->size()) break;
                        if (!swap_rb) {
                            std::memcpy(tb.pixels->data() + dst_row, src_base + src_row, tight_bpr);
                        } else {
                            for (std::uint32_t x = 0U; x < tb.width; ++x) {
                                const std::size_t s = src_row + static_cast<std::size_t>(x) * 4U;
                                const std::size_t d = dst_row + static_cast<std::size_t>(x) * 4U;
                                (*tb.pixels)[d + 0U] = src_base[s + 2U];
                                (*tb.pixels)[d + 1U] = src_base[s + 1U];
                                (*tb.pixels)[d + 2U] = src_base[s + 0U];
                                (*tb.pixels)[d + 3U] = src_base[s + 3U];
                            }
                        }
                    }
                    ctx_->Unmap(staging, 0U);
                } else {
                    ok = false;
                }
                safe_release(staging);
            }
        }

        safe_release(cbuf);
        for (std::size_t i = 0U; i < 4U; ++i) {
            safe_release(tex_srvs[i]);
            safe_release(gpu_texs[i]);
        }
        for (std::size_t i = 0U; i < 8U; ++i) {
            safe_release(uavs[i]);
            safe_release(gpu_bufs[i]);
        }
        return ok;
    }

    bool execute_render_pass(
        std::uint32_t width, std::uint32_t height,
        GpuPixelFormat format,
        GpuLoadAction load_action,
        std::array<float, 4> clear_rgba,
        float clear_depth,
        std::span<const GpuDrawCall> draws,
        std::vector<std::byte>& in_out_pixels,
        std::uint32_t bytes_per_row) override {
        if (!device_ || !ctx_ || !vs_ || !ps_ || !input_layout_ || width == 0U || height == 0U) return false;
        const DXGI_FORMAT dxgi_fmt = (format == GpuPixelFormat::bgra8_unorm)
            ? DXGI_FORMAT_B8G8R8A8_UNORM
            : DXGI_FORMAT_R8G8B8A8_UNORM;

        D3D11_TEXTURE2D_DESC td{};
        td.Width = width;
        td.Height = height;
        td.MipLevels = 1U;
        td.ArraySize = 1U;
        td.Format = dxgi_fmt;
        td.SampleDesc.Count = 1U;
        td.Usage = D3D11_USAGE_DEFAULT;
        td.BindFlags = D3D11_BIND_RENDER_TARGET;

        ID3D11Texture2D* color_tex = nullptr;
        ID3D11RenderTargetView* rtv = nullptr;
        ID3D11Texture2D* depth_tex = nullptr;
        ID3D11DepthStencilView* dsv = nullptr;
        bool ok = SUCCEEDED(device_->CreateTexture2D(&td, nullptr, &color_tex)) &&
                  SUCCEEDED(device_->CreateRenderTargetView(color_tex, nullptr, &rtv));

        if (ok) {
            D3D11_TEXTURE2D_DESC dd = td;
            dd.Format = DXGI_FORMAT_D32_FLOAT;
            dd.BindFlags = D3D11_BIND_DEPTH_STENCIL;
            ok = SUCCEEDED(device_->CreateTexture2D(&dd, nullptr, &depth_tex)) &&
                 SUCCEEDED(device_->CreateDepthStencilView(depth_tex, nullptr, &dsv));
        }

        if (ok) {
            if (load_action == GpuLoadAction::clear) {
                ctx_->ClearRenderTargetView(rtv, clear_rgba.data());
            } else if (load_action == GpuLoadAction::load &&
                       in_out_pixels.size() >= static_cast<std::size_t>(bytes_per_row) * height) {
                ctx_->UpdateSubresource(color_tex, 0U, nullptr, in_out_pixels.data(), bytes_per_row, 0U);
            }
            ctx_->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, clear_depth, 0U);

            D3D11_VIEWPORT vp{};
            vp.TopLeftX = 0.0f;
            vp.TopLeftY = 0.0f;
            vp.Width = static_cast<float>(width);
            vp.Height = static_cast<float>(height);
            vp.MinDepth = 0.0f;
            vp.MaxDepth = 1.0f;
            ctx_->RSSetViewports(1U, &vp);
            ctx_->RSSetState(rs_cull_none_);
            ctx_->OMSetRenderTargets(1U, &rtv, dsv);

            for (const auto& draw : draws) {
                if (draw.vertex_bytes.empty()) continue;
                ID3D11Buffer* vb = nullptr;
                ID3D11Buffer* ib = nullptr;
                ID3D11Buffer* mvp_cb = nullptr;
                ID3D11Texture2D* frag_tex = nullptr;
                ID3D11ShaderResourceView* frag_srv = nullptr;
                ID3D11SamplerState* frag_samp = nullptr;

                const UINT stride = draw.vertex_stride >= 40U ? draw.vertex_stride : 32U;
                const bool has_uv = stride >= 40U;
                const bool has_tex = draw.frag_tex_width > 0U && draw.frag_tex_height > 0U && !draw.frag_tex_pixels.empty();

                ID3D11VertexShader* active_vs = has_uv ? vs_uv_ : vs_;
                ID3D11PixelShader* active_ps = has_tex ? ps_textured_ : ps_;
                ID3D11InputLayout* active_il = has_uv ? input_layout_uv_ : input_layout_;
                if (draw.pipeline_id != 0U) {
                    if (const auto pit = render_pipelines_.find(draw.pipeline_id); pit != render_pipelines_.end()) {
                        active_vs = pit->second.vs;
                        active_ps = pit->second.ps;
                        active_il = input_layout_uv_;
                    }
                }

                D3D11_BUFFER_DESC vbd{};
                vbd.ByteWidth = static_cast<UINT>(draw.vertex_bytes.size());
                vbd.Usage = D3D11_USAGE_IMMUTABLE;
                vbd.BindFlags = D3D11_BIND_VERTEX_BUFFER;
                D3D11_SUBRESOURCE_DATA vinit{};
                vinit.pSysMem = draw.vertex_bytes.data();
                if (FAILED(device_->CreateBuffer(&vbd, &vinit, &vb))) { ok = false; break; }

                struct alignas(16) RenderCb {
                    float mvp[16];
                    float tint[4];
                } rcb{};
                std::copy(draw.mvp.begin(), draw.mvp.end(), rcb.mvp);
                std::copy(draw.frag_tint.begin(), draw.frag_tint.end(), rcb.tint);

                D3D11_BUFFER_DESC cbd{};
                cbd.ByteWidth = sizeof(rcb);
                cbd.Usage = D3D11_USAGE_IMMUTABLE;
                cbd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
                D3D11_SUBRESOURCE_DATA cinit{};
                cinit.pSysMem = &rcb;
                if (FAILED(device_->CreateBuffer(&cbd, &cinit, &mvp_cb))) {
                    safe_release(vb);
                    ok = false;
                    break;
                }

                if (has_tex) {
                    D3D11_TEXTURE2D_DESC ftd{};
                    ftd.Width = draw.frag_tex_width;
                    ftd.Height = draw.frag_tex_height;
                    ftd.MipLevels = 1U;
                    ftd.ArraySize = 1U;
                    ftd.Format = (draw.frag_tex_format == GpuPixelFormat::bgra8_unorm)
                        ? DXGI_FORMAT_B8G8R8A8_UNORM
                        : DXGI_FORMAT_R8G8B8A8_UNORM;
                    ftd.SampleDesc.Count = 1U;
                    ftd.Usage = D3D11_USAGE_IMMUTABLE;
                    ftd.BindFlags = D3D11_BIND_SHADER_RESOURCE;
                    D3D11_SUBRESOURCE_DATA finit{};
                    finit.pSysMem = draw.frag_tex_pixels.data();
                    finit.SysMemPitch = draw.frag_tex_bpr ? draw.frag_tex_bpr : draw.frag_tex_width * 4U;
                    if (SUCCEEDED(device_->CreateTexture2D(&ftd, &finit, &frag_tex))) {
                        (void)device_->CreateShaderResourceView(frag_tex, nullptr, &frag_srv);
                    }
                    D3D11_SAMPLER_DESC sd{};
                    sd.Filter = draw.sampler_linear ? D3D11_FILTER_MIN_MAG_MIP_LINEAR : D3D11_FILTER_MIN_MAG_MIP_POINT;
                    const D3D11_TEXTURE_ADDRESS_MODE addr =
                        draw.sampler_repeat ? D3D11_TEXTURE_ADDRESS_WRAP : D3D11_TEXTURE_ADDRESS_CLAMP;
                    sd.AddressU = addr;
                    sd.AddressV = addr;
                    sd.AddressW = addr;
                    sd.MaxLOD = D3D11_FLOAT32_MAX;
                    (void)device_->CreateSamplerState(&sd, &frag_samp);
                }

                ctx_->IASetInputLayout(active_il);
                ctx_->VSSetShader(active_vs, nullptr, 0U);
                ctx_->PSSetShader(active_ps, nullptr, 0U);
                ctx_->OMSetDepthStencilState(draw.depth_test ? dss_depth_on_ : dss_depth_off_, 0U);
                const float blend_factor[4] = {0.0f, 0.0f, 0.0f, 0.0f};
                ctx_->OMSetBlendState(draw.alpha_blend ? bs_alpha_ : nullptr, blend_factor, 0xffffffffU);
                ctx_->VSSetConstantBuffers(0U, 1U, &mvp_cb);
                ctx_->PSSetConstantBuffers(0U, 1U, &mvp_cb);
                ctx_->PSSetShaderResources(0U, 1U, &frag_srv);
                ctx_->PSSetSamplers(0U, 1U, &frag_samp);

                const UINT offset = 0U;
                ctx_->IASetVertexBuffers(0U, 1U, &vb, &stride, &offset);
                ctx_->IASetPrimitiveTopology(
                    draw.topology == GpuPrimitiveType::triangle_strip
                        ? D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP
                        : D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);

                if (draw.index_type != 0U && !draw.index_bytes.empty()) {
                    D3D11_BUFFER_DESC ibd{};
                    ibd.ByteWidth = static_cast<UINT>(draw.index_bytes.size());
                    ibd.Usage = D3D11_USAGE_IMMUTABLE;
                    ibd.BindFlags = D3D11_BIND_INDEX_BUFFER;
                    D3D11_SUBRESOURCE_DATA iinit{};
                    iinit.pSysMem = draw.index_bytes.data();
                    if (SUCCEEDED(device_->CreateBuffer(&ibd, &iinit, &ib))) {
                        ctx_->IASetIndexBuffer(
                            ib, draw.index_type == 1U ? DXGI_FORMAT_R16_UINT : DXGI_FORMAT_R32_UINT, 0U);
                        ctx_->DrawIndexed(draw.index_count, 0U, 0);
                    } else {
                        ok = false;
                    }
                } else {
                    ctx_->Draw(draw.vertex_count, 0U);
                }

                ID3D11ShaderResourceView* null_srv = nullptr;
                ID3D11SamplerState* null_samp = nullptr;
                ctx_->PSSetShaderResources(0U, 1U, &null_srv);
                ctx_->PSSetSamplers(0U, 1U, &null_samp);
                safe_release(frag_samp);
                safe_release(frag_srv);
                safe_release(frag_tex);
                safe_release(ib);
                safe_release(mvp_cb);
                safe_release(vb);
            }

            ID3D11RenderTargetView* null_rtv = nullptr;
            ctx_->OMSetRenderTargets(1U, &null_rtv, nullptr);

            // Read back rendered pixels into in_out_pixels.
            if (ok) {
                D3D11_TEXTURE2D_DESC sd = td;
                sd.Usage = D3D11_USAGE_STAGING;
                sd.BindFlags = 0U;
                sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                ID3D11Texture2D* staging = nullptr;
                if (SUCCEEDED(device_->CreateTexture2D(&sd, nullptr, &staging))) {
                    ctx_->CopyResource(staging, color_tex);
                    D3D11_MAPPED_SUBRESOURCE mapped{};
                    if (SUCCEEDED(ctx_->Map(staging, 0U, D3D11_MAP_READ, 0U, &mapped)) && mapped.pData) {
                        const std::size_t row_bytes = static_cast<std::size_t>(width) * 4U;
                        in_out_pixels.resize(static_cast<std::size_t>(bytes_per_row) * height);
                        const auto* src = static_cast<const std::byte*>(mapped.pData);
                        for (std::uint32_t y = 0U; y < height; ++y) {
                            std::memcpy(
                                in_out_pixels.data() + static_cast<std::size_t>(y) * bytes_per_row,
                                src + static_cast<std::size_t>(y) * mapped.RowPitch,
                                row_bytes);
                        }
                        ctx_->Unmap(staging, 0U);
                    } else {
                        ok = false;
                    }
                    safe_release(staging);
                } else {
                    ok = false;
                }
            }
        }

        safe_release(dsv);
        safe_release(depth_tex);
        safe_release(rtv);
        safe_release(color_tex);
        return ok;
    }

private:
    [[nodiscard]] bool init_default_render_pipeline() {
        static constexpr char kVsHlsl[] =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "struct VSIn { float4 pos : POSITION; float4 col : COLOR; };\n"
            "struct VSOut { float4 pos : SV_POSITION; float4 col : COLOR; };\n"
            "VSOut VSMain(VSIn input) {\n"
            "    VSOut o;\n"
            "    o.pos = mul(_mvp, input.pos);\n"
            "    o.col = input.col;\n"
            "    return o;\n"
            "}\n";
        static constexpr char kPsHlsl[] =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; };\n"
            "float4 PSMain(PSIn input) : SV_TARGET { return input.col * _tint; }\n";
        static constexpr char kVsUvHlsl[] =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "struct VSIn { float4 pos : POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "struct VSOut { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "VSOut VSMain(VSIn input) {\n"
            "    VSOut o;\n"
            "    o.pos = mul(_mvp, input.pos);\n"
            "    o.col = input.col;\n"
            "    o.uv = input.uv;\n"
            "    return o;\n"
            "}\n";
        static constexpr char kPsTexHlsl[] =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "Texture2D _tex0 : register(t0);\n"
            "SamplerState _samp0 : register(s0);\n"
            "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "float4 PSMain(PSIn input) : SV_TARGET { return _tex0.Sample(_samp0, input.uv) * input.col * _tint; }\n";

        ID3DBlob* vs_blob = nullptr;
        ID3DBlob* ps_blob = nullptr;
        ID3DBlob* vsuv_blob = nullptr;
        ID3DBlob* pstex_blob = nullptr;
        ID3DBlob* err = nullptr;
        const auto compile = [&](const char* src, std::size_t len, const char* entry, const char* target, ID3DBlob** out) {
            const HRESULT r = d3d_compile_(src, len, "default.hlsl", nullptr, nullptr, entry, target,
                                           D3DCOMPILE_OPTIMIZATION_LEVEL1, 0U, out, &err);
            safe_release(err);
            return SUCCEEDED(r) && *out != nullptr;
        };
        if (!compile(kVsHlsl, sizeof(kVsHlsl) - 1U, "VSMain", "vs_5_0", &vs_blob) ||
            !compile(kPsHlsl, sizeof(kPsHlsl) - 1U, "PSMain", "ps_5_0", &ps_blob) ||
            !compile(kVsUvHlsl, sizeof(kVsUvHlsl) - 1U, "VSMain", "vs_5_0", &vsuv_blob) ||
            !compile(kPsTexHlsl, sizeof(kPsTexHlsl) - 1U, "PSMain", "ps_5_0", &pstex_blob)) {
            safe_release(vs_blob);
            safe_release(ps_blob);
            safe_release(vsuv_blob);
            safe_release(pstex_blob);
            return false;
        }

        const bool ok_shaders =
            SUCCEEDED(device_->CreateVertexShader(vs_blob->GetBufferPointer(), vs_blob->GetBufferSize(), nullptr, &vs_)) &&
            SUCCEEDED(device_->CreatePixelShader(ps_blob->GetBufferPointer(), ps_blob->GetBufferSize(), nullptr, &ps_)) &&
            SUCCEEDED(device_->CreateVertexShader(vsuv_blob->GetBufferPointer(), vsuv_blob->GetBufferSize(), nullptr, &vs_uv_)) &&
            SUCCEEDED(device_->CreatePixelShader(pstex_blob->GetBufferPointer(), pstex_blob->GetBufferSize(), nullptr, &ps_textured_));

        const D3D11_INPUT_ELEMENT_DESC layout[] = {
            {"POSITION", 0U, DXGI_FORMAT_R32G32B32A32_FLOAT, 0U, 0U, D3D11_INPUT_PER_VERTEX_DATA, 0U},
            {"COLOR", 0U, DXGI_FORMAT_R32G32B32A32_FLOAT, 0U, 16U, D3D11_INPUT_PER_VERTEX_DATA, 0U},
        };
        const D3D11_INPUT_ELEMENT_DESC layout_uv[] = {
            {"POSITION", 0U, DXGI_FORMAT_R32G32B32A32_FLOAT, 0U, 0U, D3D11_INPUT_PER_VERTEX_DATA, 0U},
            {"COLOR", 0U, DXGI_FORMAT_R32G32B32A32_FLOAT, 0U, 16U, D3D11_INPUT_PER_VERTEX_DATA, 0U},
            {"TEXCOORD", 0U, DXGI_FORMAT_R32G32_FLOAT, 0U, 32U, D3D11_INPUT_PER_VERTEX_DATA, 0U},
        };
        const bool ok_layout = ok_shaders &&
            SUCCEEDED(device_->CreateInputLayout(layout, 2U, vs_blob->GetBufferPointer(), vs_blob->GetBufferSize(), &input_layout_)) &&
            SUCCEEDED(device_->CreateInputLayout(layout_uv, 3U, vsuv_blob->GetBufferPointer(), vsuv_blob->GetBufferSize(), &input_layout_uv_));
        safe_release(vs_blob);
        safe_release(ps_blob);
        safe_release(vsuv_blob);
        safe_release(pstex_blob);
        if (!ok_layout) return false;

        D3D11_RASTERIZER_DESC rd{};
        rd.FillMode = D3D11_FILL_SOLID;
        rd.CullMode = D3D11_CULL_NONE;
        rd.DepthClipEnable = TRUE;
        if (FAILED(device_->CreateRasterizerState(&rd, &rs_cull_none_))) return false;

        D3D11_DEPTH_STENCIL_DESC dsd{};
        dsd.DepthEnable = TRUE;
        dsd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ALL;
        dsd.DepthFunc = D3D11_COMPARISON_LESS_EQUAL;
        if (FAILED(device_->CreateDepthStencilState(&dsd, &dss_depth_on_))) return false;
        dsd.DepthEnable = FALSE;
        dsd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ZERO;
        if (FAILED(device_->CreateDepthStencilState(&dsd, &dss_depth_off_))) return false;

        D3D11_BLEND_DESC bd{};
        bd.RenderTarget[0].BlendEnable = TRUE;
        bd.RenderTarget[0].SrcBlend = D3D11_BLEND_SRC_ALPHA;
        bd.RenderTarget[0].DestBlend = D3D11_BLEND_INV_SRC_ALPHA;
        bd.RenderTarget[0].BlendOp = D3D11_BLEND_OP_ADD;
        bd.RenderTarget[0].SrcBlendAlpha = D3D11_BLEND_ONE;
        bd.RenderTarget[0].DestBlendAlpha = D3D11_BLEND_INV_SRC_ALPHA;
        bd.RenderTarget[0].BlendOpAlpha = D3D11_BLEND_OP_ADD;
        bd.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
        if (FAILED(device_->CreateBlendState(&bd, &bs_alpha_))) return false;
        return true;
    }

    void shutdown() noexcept {
        for (auto& [id, cs] : compute_shaders_) safe_release(cs);
        compute_shaders_.clear();
        for (auto& [id, rp] : render_pipelines_) {
            safe_release(rp.vs);
            safe_release(rp.ps);
        }
        render_pipelines_.clear();
        safe_release(bs_alpha_);
        safe_release(dss_depth_off_);
        safe_release(dss_depth_on_);
        safe_release(rs_cull_none_);
        safe_release(input_layout_uv_);
        safe_release(input_layout_);
        safe_release(ps_textured_);
        safe_release(vs_uv_);
        safe_release(ps_);
        safe_release(vs_);
        safe_release(ctx_);
        safe_release(device_);
        if (compiler_dll_) { ::FreeLibrary(compiler_dll_); compiler_dll_ = nullptr; }
        if (d3d11_dll_) { ::FreeLibrary(d3d11_dll_); d3d11_dll_ = nullptr; }
        if (dxgi_dll_) { ::FreeLibrary(dxgi_dll_); dxgi_dll_ = nullptr; }
    }

    struct CustomRenderPipeline {
        ID3D11VertexShader* vs{};
        ID3D11PixelShader* ps{};
    };

    HMODULE dxgi_dll_{};
    HMODULE d3d11_dll_{};
    HMODULE compiler_dll_{};
    FnD3DCompile d3d_compile_{};
    ID3D11Device* device_{};
    ID3D11DeviceContext* ctx_{};
    ID3D11VertexShader* vs_{};
    ID3D11PixelShader* ps_{};
    ID3D11VertexShader* vs_uv_{};
    ID3D11PixelShader* ps_textured_{};
    ID3D11InputLayout* input_layout_{};
    ID3D11InputLayout* input_layout_uv_{};
    ID3D11RasterizerState* rs_cull_none_{};
    ID3D11DepthStencilState* dss_depth_on_{};
    ID3D11DepthStencilState* dss_depth_off_{};
    ID3D11BlendState* bs_alpha_{};
    std::unordered_map<std::uint32_t, ID3D11ComputeShader*> compute_shaders_;
    std::unordered_map<std::uint32_t, CustomRenderPipeline> render_pipelines_;
    std::string adapter_name_;
    std::uint64_t vram_bytes_{};
    bool is_hw_{};
};

} // namespace

std::unique_ptr<HostGpuHardwareBackend> create_d3d11_gpu_backend() {
    auto backend = std::make_unique<D3D11GpuBackend>();
    if (!backend->init()) return nullptr;
    return backend;
}

} // namespace macosarm

#else

namespace macosarm {
std::unique_ptr<HostGpuHardwareBackend> create_d3d11_gpu_backend() {
    return nullptr;
}
} // namespace macosarm

#endif
