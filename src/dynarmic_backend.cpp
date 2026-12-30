#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/darwin_commpage.hpp"

#include <dynarmic/common/fp/fpcr.h>
#include <dynarmic/common/fp/fpsr.h>
#include <dynarmic/common/fp/op/FPMulAdd.h>
#include <dynarmic/common/fp/op/FPRoundInt.h>
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/A64/config.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace macosarm {
namespace {

template <typename T>
[[nodiscard]] T decode_little_endian(const std::array<std::byte, sizeof(T)>& bytes) noexcept {
    T value{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        value |= static_cast<T>(std::to_integer<unsigned char>(bytes[i])) << (i * 8);
    }
    return value;
}

template <typename T>
[[nodiscard]] std::array<std::byte, sizeof(T)> encode_little_endian(T value) noexcept {
    std::array<std::byte, sizeof(T)> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::byte>((value >> (i * 8)) & static_cast<T>(0xff));
    }
    return bytes;
}

[[nodiscard]] std::array<std::byte, 16> encode_little_endian(Dynarmic::A64::Vector value) noexcept {
    const auto low = encode_little_endian(value[0]);
    const auto high = encode_little_endian(value[1]);
    std::array<std::byte, 16> bytes{};
    for (std::size_t i = 0; i < low.size(); ++i) {
        bytes[i] = low[i];
        bytes[i + low.size()] = high[i];
    }
    return bytes;
}

enum class PauthDispatch {
    not_pauth,
    executed,
    failed,
};

constexpr std::uint32_t kPacia1716 = 0xd503211fU;
constexpr std::uint32_t kPacib1716 = 0xd503215fU;
constexpr std::uint32_t kAutia1716 = 0xd503219fU;
constexpr std::uint32_t kAutib1716 = 0xd50321dfU;
constexpr std::uint32_t kXpaclri = 0xd50320ffU;
constexpr std::uint32_t kPaciaz = 0xd503231fU;
constexpr std::uint32_t kPaciasp = 0xd503233fU;
constexpr std::uint32_t kPacibz = 0xd503235fU;
constexpr std::uint32_t kPacibsp = 0xd503237fU;
constexpr std::uint32_t kAutiaz = 0xd503239fU;
constexpr std::uint32_t kAutiasp = 0xd50323bfU;
constexpr std::uint32_t kAutibz = 0xd50323dfU;
constexpr std::uint32_t kAutibsp = 0xd50323ffU;

[[nodiscard]] bool is_pacga(std::uint32_t instruction) noexcept {
    return (instruction & 0xffe0fc00U) == 0x9ac03000U;
}

[[nodiscard]] bool is_register_pointer_auth(std::uint32_t instruction) noexcept {
    const auto opcode = instruction & 0xfffffc00U;
    const bool explicit_modifier = opcode >= 0xdac10000U && opcode <= 0xdac11c00U;
    const bool implicit_modifier = opcode >= 0xdac12000U && opcode <= 0xdac14400U &&
        (instruction & 0x3e0U) == 0x3e0U;
    return explicit_modifier || implicit_modifier;
}

[[nodiscard]] bool is_authenticated_branch(std::uint32_t instruction) noexcept {
    const auto opcode = instruction & ~0x00200400U; // link and key bits
    return (opcode & 0xfffffc00U) == 0xd71f0800U ||
        (opcode & 0xfffffc1fU) == 0xd61f081fU ||
        (instruction & ~0x400U) == 0xd65f0bffU;
}

[[nodiscard]] bool is_pointer_auth_instruction(std::uint32_t instruction) noexcept {
    switch (instruction) {
    case kPacia1716:
    case kPacib1716:
    case kAutia1716:
    case kAutib1716:
    case kXpaclri:
    case kPaciaz:
    case kPaciasp:
    case kPacibz:
    case kPacibsp:
    case kAutiaz:
    case kAutiasp:
    case kAutibz:
    case kAutibsp:
        return true;
    default:
        return is_register_pointer_auth(instruction) || is_authenticated_branch(instruction) || is_pacga(instruction);
    }
}

// Darwin user data accesses use top-byte ignore. Keep the remaining address
// bits (including any unstripped PAC), register values and code PCs intact.
[[nodiscard]] constexpr std::uint64_t data_address(std::uint64_t address) noexcept {
    return address & ~PointerAuthenticator::kDataTagMask;
}

[[nodiscard]] bool is_scalar_lse(std::uint32_t instruction) noexcept {
    // Atomic memory operations LDADD through SWP, scalar CAS and LDAPR.
    return ((instruction & 0x3f200c00U) == 0x38200000U && ((instruction >> 12) & 15U) <= 8U) ||
           (instruction & 0x3fa07c00U) == 0x08a07c00U ||
           (instruction & 0x3ffffc00U) == 0x38bfc000U;
}

[[nodiscard]] bool is_scalar_fp16(std::uint32_t insn) noexcept {
    // ARMv8.2-A FEAT_FP16 scalar half-precision instructions (ftype == 0b11).
    if ((insn & 0xffe0fc07U) == 0x1ee02000U) return true; // FCMP / FCMPE H
    if ((insn & 0xffe00c10U) == 0x1ee00400U) return true; // FCCMP / FCCMPE H
    if ((insn & 0xffe07c00U) == 0x1ee04000U) {
        const auto opc = (insn >> 15) & 0x3fU;
        return opc <= 3U || (opc >= 8U && opc <= 12U) || opc == 14U || opc == 15U;
    }
    if ((insn & 0xffe00c00U) == 0x1ee00800U) return ((insn >> 12) & 0xfU) <= 8U; // 2-src FP16
    if ((insn & 0xffe00c00U) == 0x1ee00c00U) return true; // FCSEL H
    if ((insn & 0xffc00000U) == 0x1fc00000U) return true; // FMADD/FMSUB/FNMADD/FNMSUB H
    if ((insn & 0xffe01fe0U) == 0x1ee01000U) return true; // FMOV H, #imm
    if ((insn & 0x7fe0fc00U) == 0x1ee00000U) return true; // FP16 <-> GP int convert/move
    return false;
}

[[nodiscard]] bool is_advsimd_fp16(std::uint32_t insn) noexcept {
    // 1. AdvSIMD FP16 indexed element (vector & scalar): FMLA/FMLS/FMUL/FMULX .4h/.8h/h, .h[idx]
    if ((insn & 0x9fc00400U) == 0x0f000000U || (insn & 0xdfc00400U) == 0x5f000000U) {
        const std::uint32_t u = (insn >> 29U) & 1U;
        const std::uint32_t opc = (insn >> 12U) & 0xfU;
        if ((u == 0U && (opc == 1U || opc == 5U || opc == 9U)) || (u == 1U && opc == 9U)) return true;
    }
    // 2. AdvSIMD FP16 modified immediate: FMOV Vd.4h/.8h, #imm8
    if ((insn & 0xbff8fc00U) == 0x0f00fc00U) return true;
    // 3. AdvSIMD FP16 three-same (vector & scalar)
    if ((insn & 0x9f60c400U) == 0x0e400400U || (insn & 0xdf60c400U) == 0x5e400400U) return true;
    // 4. AdvSIMD FP16 two-reg misc (vector & scalar)
    if ((insn & 0x9f7e0c00U) == 0x0e780800U || (insn & 0xdf7e0c00U) == 0x5e780800U) return true;
    // 5. AdvSIMD FP16 across-lanes: FMAXV/FMINV/FMAXNMV/FMINNMV .4h/.8h
    if ((insn & 0xbf7fcc00U) == 0x0e30c800U) {
        const std::uint32_t opc = (insn >> 12U) & 0xfU;
        if (opc == 0xcU || opc == 0xfU) return true;
    }
    return false;
}

[[nodiscard]] bool is_lrcpc2_mem(std::uint32_t insn) noexcept {
    // ARMv8.4-A FEAT_LRCPC2: LDAPUR{B,SB,H,SH,W,SW,X} / STLUR{B,H,W,X}.
    if ((insn & 0x3f200c00U) != 0x19000000U) return false;
    const std::uint32_t size = (insn >> 30U) & 3U;
    const std::uint32_t opc = (insn >> 22U) & 3U;
    if (opc <= 1U) return true;
    if (opc == 2U) return size <= 2U;
    return size <= 1U;
}

[[nodiscard]] bool is_setf_flagm(std::uint32_t insn) noexcept {
    // ARMv8.4-A FEAT_FlagM: SETF8, SETF16.
    return (insn & 0xffffbc1fU) == 0x3a00080dU;
}

[[nodiscard]] bool is_frintts(std::uint32_t insn) noexcept {
    // ARMv8.5-A FEAT_FRINTTS: scalar & vector FRINT32Z/X, FRINT64Z/X.
    // Scalar bits 22, 16 and 15 select D/S, 64/32 and X/Z respectively.
    if ((insn & 0xffbe7c00U) == 0x1e284000U) return true;
    if ((insn & 0x9fbfec00U) == 0x0e21e800U) {
        const bool is_f64 = ((insn >> 22U) & 1U) != 0U;
        const bool q = ((insn >> 30U) & 1U) != 0U;
        return !is_f64 || q;
    }
    return false;
}

[[nodiscard]] bool is_fhm_fmlal(std::uint32_t insn) noexcept {
    // ARMv8.2-A FEAT_FHM: FMLAL/FMLAL2/FMLSL/FMLSL2 (vector & indexed element).
    return (insn & 0xbf60fc00U) == 0x0e20ec00U ||
           (insn & 0xbf60fc00U) == 0x2e20cc00U ||
           (insn & 0xbfc0b400U) == 0x0f800000U ||
           (insn & 0xbfc0b400U) == 0x2f808000U;
}

[[nodiscard]] float fp16_to_f32(std::uint16_t h) noexcept {
    const std::uint32_t sign = (static_cast<std::uint32_t>(h) & 0x8000U) << 16U;
    const std::uint32_t exp = (static_cast<std::uint32_t>(h) >> 10U) & 0x1fU;
    const std::uint32_t frac = static_cast<std::uint32_t>(h) & 0x3ffU;
    std::uint32_t bits = 0U;
    if (exp == 0U) {
        if (frac == 0U) {
            bits = sign;
        } else {
            // Subnormal half -> normalized float32
            std::uint32_t f = frac;
            int e = -14;
            while ((f & 0x400U) == 0U) { f <<= 1U; --e; }
            f &= 0x3ffU;
            bits = sign | (static_cast<std::uint32_t>(e + 127) << 23U) | (f << 13U);
        }
    } else if (exp == 31U) {
        bits = sign | 0x7f800000U | (frac != 0U ? (0x00400000U | (frac << 13U)) : 0U);
    } else {
        bits = sign | ((exp + 112U) << 23U) | (frac << 13U);
    }
    return std::bit_cast<float>(bits);
}

[[nodiscard]] std::uint16_t f32_to_fp16(float value) noexcept {
    const std::uint32_t bits = std::bit_cast<std::uint32_t>(value);
    const std::uint16_t sign = static_cast<std::uint16_t>((bits >> 16U) & 0x8000U);
    const std::int32_t exp = static_cast<std::int32_t>((bits >> 23U) & 0xffU) - 127;
    const std::uint32_t frac = bits & 0x7fffffU;
    if (exp == 128) {
        if (frac == 0U) return static_cast<std::uint16_t>(sign | 0x7c00U); // Inf
        return static_cast<std::uint16_t>(sign | 0x7e00U | static_cast<std::uint16_t>(frac >> 13U)); // QNaN
    }
    if (exp > 15) return static_cast<std::uint16_t>(sign | 0x7c00U); // Overflow -> Inf
    if (exp < -24) return sign; // Underflow -> signed zero
    if (exp < -14) {
        const std::uint32_t sig = 0x800000U | frac;
        const unsigned shift = static_cast<unsigned>(-14 - exp + 13);
        const std::uint32_t rem_mask = (1U << shift) - 1U;
        const std::uint32_t half_bit = 1U << (shift - 1U);
        std::uint32_t out = sig >> shift;
        const std::uint32_t rem = sig & rem_mask;
        if (rem > half_bit || (rem == half_bit && (out & 1U) != 0U)) ++out;
        return static_cast<std::uint16_t>(sign | out);
    }
    std::uint32_t out_exp = static_cast<std::uint32_t>(exp + 15);
    std::uint32_t out_frac = frac >> 13U;
    const std::uint32_t rem = frac & 0x1fffU;
    if (rem > 0x1000U || (rem == 0x1000U && (out_frac & 1U) != 0U)) {
        ++out_frac;
        if (out_frac == 0x400U) { out_frac = 0U; ++out_exp; }
        if (out_exp >= 31U) return static_cast<std::uint16_t>(sign | 0x7c00U);
    }
    return static_cast<std::uint16_t>(sign | (out_exp << 10U) | out_frac);
}

[[nodiscard]] bool eval_a64_cond(std::uint32_t pstate, std::uint32_t cond) noexcept {
    const bool n = (pstate & (1U << 31U)) != 0U;
    const bool z = (pstate & (1U << 30U)) != 0U;
    const bool c = (pstate & (1U << 29U)) != 0U;
    const bool v = (pstate & (1U << 28U)) != 0U;
    bool res = false;
    switch (cond >> 1U) {
    case 0U: res = z; break;
    case 1U: res = c; break;
    case 2U: res = n; break;
    case 3U: res = v; break;
    case 4U: res = c && !z; break;
    case 5U: res = (n == v); break;
    case 6U: res = (n == v) && !z; break;
    default: return true;
    }
    return (cond & 1U) != 0U ? !res : res;
}

} // namespace

struct DynarmicBackend::Impl final : Dynarmic::A64::UserCallbacks {
    Impl() : Impl(std::nullopt) {}

    explicit Impl(std::optional<PointerAuthenticator> authenticator) : pointer_auth(authenticator) {
        Dynarmic::A64::UserConfig config{};
        config.callbacks = this;
        // One translated context runs at a time. The pinned callback path
        // needs a monitor even for one emulated processor.
        config.global_monitor = &exclusive_monitor;
        config.enable_cycle_counting = true;
        // Disable MiscIROpt (A64MergeInterpretBlocksPass) so Interpret terminals
        // used for custom PAC/LSE/FJCVTZS/CNTVCT instructions never scan across
        // following zero-padding words and inflate block cycle counts.
        config.optimizations = Dynarmic::all_safe_optimizations & ~Dynarmic::OptimizationFlag::MiscIROpt;
        config.hook_hint_instructions = true;
        config.wall_clock_cntpct = true;
        config.cntfrq_el0 = kGuestCounterFrequency;
        config.check_halt_on_memory_access = true;
        config.code_cache_size = 64 * 1024 * 1024;
        config.tpidrro_el0 = &tpidrro_el0;
        jit = std::make_unique<Dynarmic::A64::Jit>(config);
    }

    [[nodiscard]] static bool is_custom_emulated_instruction(std::uint32_t instruction) noexcept {
        return (instruction & ~31U) == 0xd53be040U ||                 // MRS Xd, CNTVCT_EL0
               is_pointer_auth_instruction(instruction) ||             // PAC/AUT/XPAC/BRAA/BLRAA/RETAB/PACGA
               (instruction & 0xff200400U) == 0xf8200400U ||           // LDRAA / LDRAB
               (instruction & 0xfffffc00U) == 0x1e7e0000U ||           // FJCVTZS
               is_scalar_lse(instruction) ||                           // LDADD/CAS/SWP/LDCLR/...
               (instruction & 0xbfa07c00U) == 0x08207c00U ||           // CASP
               is_scalar_fp16(instruction) ||                          // ARMv8.2-A FEAT_FP16 scalar
               is_advsimd_fp16(instruction) ||                         // ARMv8.2-A FEAT_FP16 AdvSIMD
               is_lrcpc2_mem(instruction) ||                           // ARMv8.4-A FEAT_LRCPC2
               is_setf_flagm(instruction) ||                           // ARMv8.4-A FEAT_FlagM
               is_frintts(instruction) ||                              // ARMv8.5-A FEAT_FRINTTS
               is_fhm_fmlal(instruction);                              // ARMv8.2-A FEAT_FHM
    }

    void emulate_custom_at(std::uint64_t pc, std::uint32_t instruction) {
        instruction_pc = pc;
        jit->SetPC(pc);
        if ((instruction & ~31U) == 0xd53be040U) {
            const auto ticks = counter_source != nullptr ? counter_source->counter_ticks() : std::nullopt;
            if (!ticks || pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
                record_stop({StopReason::backend_error, 0, 0, VmError::none});
                return;
            }
            const auto destination = instruction & 31U;
            if (destination != 31) {
                auto registers = jit->GetRegisters();
                registers[destination] = *ticks;
                jit->SetRegisters(registers);
            }
            jit->SetPC(pc + 4U);
            return;
        }
        if (is_pointer_auth_instruction(instruction)) {
            const PauthDispatch dispatch = emulate_pointer_auth_instruction(instruction);
            if (dispatch == PauthDispatch::failed) {
                record_stop({StopReason::exception, 0, 0, VmError::none});
                return;
            }
            if (dispatch == PauthDispatch::executed) {
                return;
            }
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        if ((instruction & 0xff200400U) == 0xf8200400U) {
            emulate_authenticated_load(instruction);
        } else if ((instruction & 0xfffffc00U) == 0x1e7e0000U) {
            emulate_fjcvtzs(instruction);
        } else if (is_scalar_lse(instruction)) {
            emulate_scalar_lse(instruction);
        } else if ((instruction & 0xbfa07c00U) == 0x08207c00U) {
            emulate_casp(instruction);
        } else if (is_scalar_fp16(instruction)) {
            emulate_scalar_fp16(instruction);
        } else if (is_advsimd_fp16(instruction)) {
            emulate_advsimd_fp16(instruction);
        } else if (is_lrcpc2_mem(instruction)) {
            emulate_lrcpc2_mem(instruction);
        } else if (is_setf_flagm(instruction)) {
            emulate_setf_flagm(instruction);
        } else if (is_frintts(instruction)) {
            emulate_frintts(instruction);
        } else if (is_fhm_fmlal(instruction)) {
            emulate_fhm_fmlal(instruction);
        } else {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
        }
    }

    void clear_exclusive_state() noexcept {
        // Clear both the local flag and the saved reservation outside Step().
        jit->ClearExclusiveState();
        exclusive_monitor.Clear();
    }

    [[nodiscard]] ExecutionResult run(
        CpuState& state,
        GuestAddressSpace& new_address_space,
        std::uint64_t instruction_budget,
        CpuCounterSource* counter = nullptr) {

        if (instruction_budget == 0) {
            return {StopReason::instruction_budget, 0, 0, VmError::none};
        }

        DarwinCommpageClockScope commpage_clock(new_address_space, counter);
        counter_source = counter;
        struct ClearCounter {
            CpuCounterSource*& source;
            ~ClearCounter() { source = nullptr; }
        } clear_counter{counter_source};

        // Preserve reservations across budget slices of the same CpuState.
        // Relocating that object or redirecting its PC can fail a store spuriously.
        // The API has no context ID for a replacement at the same address and PC.
        if (last_cpu != &state || address_space != &new_address_space || jit->GetPC() != state.pc) {
            clear_exclusive_state();
            last_cpu = &state;
        }
        if (address_space != &new_address_space) {
            address_space = &new_address_space;
            observed_code_generation = address_space->code_generation();
            jit->ClearCache();
        }

        pending_result.reset();
        jit->ClearHalt(Dynarmic::HaltReason::UserDefined1);
        jit->ClearHalt(Dynarmic::HaltReason::UserDefined2);
        jit->ClearHalt(Dynarmic::HaltReason::MemoryAbort);
        copy_state_to_jit(state);

        constexpr std::uint64_t kBlockTailThreshold = 4096U;
        constexpr std::uint64_t kMaxBlockSlice = 10'000'000ULL;
        std::uint64_t executed = 0;
        while (executed < instruction_budget) {
            pending_result.reset();
            fault_pc_exact = false;
            code_generation_halted = false;
            jit->ClearHalt(Dynarmic::HaltReason::UserDefined1);
            jit->ClearHalt(Dynarmic::HaltReason::UserDefined2);
            jit->ClearHalt(Dynarmic::HaltReason::MemoryAbort);
            // Host-side mapping or protection changes between runs and guest
            // stores into code during the previous step all surface as a new
            // code generation; drop stale translations before fetching.
            synchronize_code_generation();

            const std::uint64_t remaining = instruction_budget - executed;
            if (remaining > kBlockTailThreshold) {
                in_block_run = true;
                run_ticks_executed = 0;
                run_ticks_limit = std::min(remaining - kBlockTailThreshold, kMaxBlockSlice);
                const auto halt_reason = jit->Run();
                in_block_run = false;
                executed += run_ticks_executed;

                if (pending_result.has_value()) {
                    ExecutionResult result = *pending_result;
                    if (result.reason == StopReason::memory_fault && result.fault.has_value() && !fault_pc_exact) {
                        result.fault->pc = jit->GetPC();
                    }
                    result.instructions_executed = std::max<std::uint64_t>(executed, 1ULL);
                    if (result.reason != StopReason::yielded) {
                        clear_exclusive_state();
                    }
                    copy_state_from_jit(state);
                    return result;
                }
                if (code_generation_halted ||
                    (halt_reason & Dynarmic::HaltReason::CacheInvalidation) != Dynarmic::HaltReason{}) {
                    continue;
                }
                if (run_ticks_executed == 0) {
                    // Defensive fallback if a zero-tick return occurred without a halt result.
                    break;
                }
                continue;
            }

            const std::optional<std::uint32_t> instruction = peek_instruction();
            instruction_pc = jit->GetPC();
            if (instruction.has_value() && is_custom_emulated_instruction(*instruction)) {
                emulate_custom_at(instruction_pc, *instruction);
            } else {
                (void)jit->Step();
            }
            ++executed;

            if (pending_result.has_value()) {
                ExecutionResult result = *pending_result;
                result.instructions_executed = executed;
                if (result.reason != StopReason::yielded) {
                    clear_exclusive_state();
                }
                copy_state_from_jit(state);
                return result;
            }
        }

        copy_state_from_jit(state);
        return {StopReason::instruction_budget, executed, 0, VmError::none};
    }

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override {
        std::array<std::byte, 4> bytes{};
        const VmResult result = active_memory().fetch_code(vaddr, bytes);
        if (!result) {
            if (!in_block_run) {
                fault_pc_exact = true;
                instruction_pc = vaddr;
                record_memory_fault(result.error, vaddr);
            }
            return std::nullopt;
        }
        const auto insn = decode_little_endian<std::uint32_t>(bytes);
        if (in_block_run && is_custom_emulated_instruction(insn)) {
            return 0x00000000U;
        }
        return insn;
    }

    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override {
        return read_scalar<std::uint8_t>(vaddr);
    }

    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override {
        return read_scalar<std::uint16_t>(vaddr);
    }

    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override {
        return read_scalar<std::uint32_t>(vaddr);
    }

    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override {
        return read_scalar<std::uint64_t>(vaddr);
    }

    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override {
        std::array<std::byte, 16> bytes{};
        const VmResult result = active_memory().read(data_address(vaddr), bytes);
        if (!result) {
            record_memory_fault(result.error, vaddr, Dynarmic::HaltReason::MemoryAbort);
            return {};
        }

        std::array<std::byte, 8> low_bytes{};
        std::array<std::byte, 8> high_bytes{};
        for (std::size_t i = 0; i < 8; ++i) {
            low_bytes[i] = bytes[i];
            high_bytes[i] = bytes[i + 8];
        }
        return {
            decode_little_endian<std::uint64_t>(low_bytes),
            decode_little_endian<std::uint64_t>(high_bytes),
        };
    }

    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override {
        write_scalar(vaddr, value);
    }

    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override {
        write_scalar(vaddr, value);
    }

    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override {
        write_scalar(vaddr, value);
    }

    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override {
        write_scalar(vaddr, value);
    }

    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override {
        write_bytes(vaddr, encode_little_endian(value));
    }

    bool MemoryWriteExclusive8(Dynarmic::A64::VAddr vaddr, std::uint8_t value, std::uint8_t expected) override {
        return write_exclusive(vaddr, value, expected);
    }

    bool MemoryWriteExclusive16(Dynarmic::A64::VAddr vaddr, std::uint16_t value, std::uint16_t expected) override {
        return write_exclusive(vaddr, value, expected);
    }

    bool MemoryWriteExclusive32(Dynarmic::A64::VAddr vaddr, std::uint32_t value, std::uint32_t expected) override {
        return write_exclusive(vaddr, value, expected);
    }

    bool MemoryWriteExclusive64(Dynarmic::A64::VAddr vaddr, std::uint64_t value, std::uint64_t expected) override {
        return write_exclusive(vaddr, value, expected);
    }

    bool MemoryWriteExclusive128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value,
                                 Dynarmic::A64::Vector expected) override {
        return write_exclusive(vaddr, value, expected);
    }

    void InterpreterFallback(Dynarmic::A64::VAddr pc, std::size_t) override {
        if (in_block_run) {
            std::array<std::byte, 4> bytes{};
            const VmResult fetched = active_memory().fetch_code(pc, bytes);
            if (!fetched) {
                fault_pc_exact = true;
                instruction_pc = pc;
                record_memory_fault(fetched.error, pc);
                return;
            }
            const auto instruction = decode_little_endian<std::uint32_t>(bytes);
            if (is_custom_emulated_instruction(instruction)) {
                fault_pc_exact = true;
                emulate_custom_at(pc, instruction);
                if (!pending_result.has_value()) {
                    fault_pc_exact = false;
                    if (active_memory().code_generation() != observed_code_generation) {
                        observed_code_generation = active_memory().code_generation();
                        code_generation_halted = true;
                        jit->ClearCache();
                    }
                }
                return;
            }
        }
        record_stop({StopReason::backend_error, 0, 0, VmError::none});
    }

    void CallSVC(std::uint32_t swi) override {
        record_stop({StopReason::supervisor_call, 0, swi, VmError::none});
    }

    void ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) override {
        if (!pending_result.has_value()) {
            if (exception == Dynarmic::A64::Exception::NoExecuteFault) {
                std::array<std::byte, 4> bytes{};
                const VmResult result = active_memory().fetch_code(pc, bytes);
                fault_pc_exact = true;
                instruction_pc = pc;
                jit->SetPC(pc);
                record_memory_fault(result ? VmError::protection : result.error, pc);
                return;
            }
            // The pinned A64 translator reports ARMv8 scheduling/event hints
            // (YIELD, WFE, WFI, SEV, SEVL) through its exception callback.
            // Treat all five as cooperative yields so multi-threaded Darwin
            // waiters (e.g. libdispatch _dispatch_wait_for_enqueuer ldxr+wfe)
            // cleanly hand off to runnable peer threads instead of faulting.
            const bool scheduling_hint =
                exception == Dynarmic::A64::Exception::Yield ||
                exception == Dynarmic::A64::Exception::WaitForEvent ||
                exception == Dynarmic::A64::Exception::WaitForInterrupt ||
                exception == Dynarmic::A64::Exception::SendEvent ||
                exception == Dynarmic::A64::Exception::SendEventLocal;
            record_stop({scheduling_hint ? StopReason::yielded : StopReason::exception,
                         0, 0, VmError::none});
        }
    }

    void InstructionCacheOperationRaised(Dynarmic::A64::InstructionCacheOperation op,
                                         Dynarmic::A64::VAddr value) override {
        if (op == Dynarmic::A64::InstructionCacheOperation::InvalidateByVAToPoU) {
            jit->InvalidateCacheRange(value & ~63ULL, 64U);
        } else {
            jit->ClearCache();
        }
        code_generation_halted = true;
    }

    void AddTicks(std::uint64_t ticks) override {
        if (in_block_run) {
            run_ticks_executed += ticks;
        }
    }

    std::uint64_t GetTicksRemaining() override {
        if (!in_block_run || run_ticks_executed >= run_ticks_limit) {
            return 0;
        }
        return run_ticks_limit - run_ticks_executed;
    }
    std::uint64_t GetCNTPCT() override {
        const auto ticks = counter_source != nullptr ? counter_source->counter_ticks() : std::nullopt;
        if (!ticks) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return 0;
        }
        return *ticks;
    }

private:
    // The address space advances its code generation whenever guest code
    // bytes, execute permissions, or mappings may have changed. Dynarmic caches
    // translated blocks by guest PC, so drop every cached block before the next
    // fetch once the generation moves.
    void synchronize_code_generation() {
        const std::uint64_t generation = address_space->code_generation();
        if (generation != observed_code_generation) {
            observed_code_generation = generation;
            jit->ClearCache();
        }
    }

    std::uint64_t observed_code_generation{};

    [[nodiscard]] std::optional<std::uint32_t> peek_instruction() const {
        std::array<std::byte, 4> bytes{};
        const VmResult result = address_space->fetch_code(jit->GetPC(), bytes);
        if (!result) {
            return std::nullopt;
        }
        return decode_little_endian<std::uint32_t>(bytes);
    }

    void emulate_fjcvtzs(std::uint32_t instruction) {
        // ARMv8.3-A FEAT_JSCVT: FJCVTZS Wd, Dn (0x1e7e0000 | Rn<<5 | Rd).
        // Converts IEEE-754 binary64 Dn toward zero to signed 32-bit integer
        // modulo 2^32, zero-extended to Xd, setting PSTATE NZCV = {0, Z, 0, 0}
        // where Z=1 iff Dn is finite, has no fractional part, is not -0.0,
        // and fits in [-2^31, 2^31 - 1].
        if (instruction_pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        const auto rd = instruction & 31U;
        const auto rn = (instruction >> 5) & 31U;
        const auto vectors = jit->GetVectors();
        const std::uint64_t bits = vectors[rn][0];
        const bool sign = (bits >> 63U) != 0U;
        const std::uint32_t exp = static_cast<std::uint32_t>((bits >> 52U) & 0x7ffU);
        const std::uint64_t frac = bits & ((std::uint64_t{1} << 52U) - 1U);

        std::uint32_t uval = 0U;
        bool exact = false;
        if (exp == 0x7ffU) {
            uval = 0U;
            exact = false;
        } else if (exp == 0U && frac == 0U) {
            uval = 0U;
            exact = !sign; // +0.0 -> Z=1, -0.0 -> Z=0
        } else {
            const int e = exp == 0U ? -1022 : static_cast<int>(exp) - 1023;
            const std::uint64_t sig = exp == 0U ? frac : ((std::uint64_t{1} << 52U) | frac);
            const int sh = e - 52;
            if (sh < -52) {
                uval = 0U;
                exact = false;
            } else if (sh >= 32) {
                uval = 0U;
                exact = false;
            } else if (sh < 0) {
                const unsigned rshift = static_cast<unsigned>(-sh);
                const std::uint64_t mag = sig >> rshift;
                const bool frac_lost = (sig & ((std::uint64_t{1} << rshift) - 1U)) != 0U;
                const std::uint32_t low32 = static_cast<std::uint32_t>(mag);
                uval = sign ? (0U - low32) : low32;
                exact = !frac_lost && (sign ? mag <= 0x80000000ULL : mag <= 0x7fffffffULL);
            } else {
                const unsigned lshift = static_cast<unsigned>(sh);
                const std::uint32_t low32 = static_cast<std::uint32_t>(sig) << lshift;
                uval = sign ? (0U - low32) : low32;
                exact = false; // e >= 52, strictly outside int32 range
            }
        }

        if (rd != 31U) {
            auto registers = jit->GetRegisters();
            registers[rd] = uval;
            jit->SetRegisters(registers);
        }
        std::uint32_t pstate = jit->GetPstate();
        pstate &= ~0xf0000000U; // Clear N, Z, C, V
        if (exact) pstate |= 0x40000000U; // Set Z
        jit->SetPstate(pstate);
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_authenticated_load(std::uint32_t instruction) {
        // LDRAA / LDRAB authenticate the base with a zero modifier, then add
        // the signed, scaled S:imm9 offset. Writeback follows a successful read.
        const auto base = (instruction >> 5) & 31U;
        const auto target = instruction & 31U;
        const bool writeback = (instruction & (1U << 11)) != 0;
        if (!pointer_auth || (writeback && base == target && base != 31)) {
            record_stop({StopReason::exception, 0, 0, VmError::none});
            return;
        }
        auto registers = jit->GetRegisters();
        const auto raw = base == 31 ? jit->GetSP() : registers[base];
        if (base == 31 && (raw & 15U)) {
            record_memory_fault(VmError::unaligned, raw);
            return;
        }
        const auto key = (instruction & (1U << 23)) ? PointerAuthKey::data_b : PointerAuthKey::data_a;
        const auto verified = pointer_auth->authenticate(raw, key, 0);
        if (!verified) {
            record_stop({StopReason::exception, 0, 0, VmError::none});
            return;
        }
        const auto immediate = static_cast<int>((instruction >> 12) & 0x1ffU) - ((instruction & (1U << 22)) ? 512 : 0);
        const auto address = verified.pointer + static_cast<std::uint64_t>(immediate * 8);
        const auto value = MemoryRead64(address);
        if (pending_result) return;
        if (target != 31) registers[target] = value;
        if (writeback) {
            if (base == 31) jit->SetSP(address);
            else registers[base] = address;
        }
        jit->SetRegisters(registers);
        jit->SetPC(instruction_pc + 4);
    }

    void emulate_casp(std::uint32_t instruction) {
        const auto compare = (instruction >> 16) & 31U;
        const auto base = (instruction >> 5) & 31U;
        const auto replacement = instruction & 31U;
        if ((compare | replacement) & 1U) {
            record_stop({StopReason::exception, 0, 0, VmError::none});
            return;
        }

        auto registers = jit->GetRegisters();
        const auto address = base == 31 ? jit->GetSP() : registers[base];
        const bool wide = (instruction & (1U << 30)) != 0;
        const auto size = wide ? 16U : 8U;
        if ((address & (size - 1)) != 0 || (base == 31 && (address & 15U) != 0)) {
            record_memory_fault(VmError::unaligned, address);
            return;
        }
        const auto writable = active_memory().probe_write(data_address(address), size);
        if (!writable) {
            record_memory_fault(writable.error, address);
            return;
        }

        // All four ordering variants are indivisible in the serialized guest.
        // Access the pair in one VM operation, including when both halves are W registers.
        const auto pair = [&](unsigned first) -> Dynarmic::A64::Vector {
            const auto mask = wide ? UINT64_MAX : UINT32_MAX;
            return {registers[first] & mask, first == 30 ? 0 : registers[first + 1] & mask};
        };
        Dynarmic::A64::Vector old{};
        if (wide) {
            old = MemoryRead128(address);
        } else {
            const auto value = MemoryRead64(address);
            old = {value & UINT32_MAX, value >> 32};
        }
        if (pending_result) return;
        if (old == pair(compare)) {
            const auto next = pair(replacement);
            if (wide) {
                MemoryWrite128(address, next);
            } else {
                MemoryWrite64(address, next[0] | (next[1] << 32));
            }
            if (pending_result) return;
            clear_exclusive_state();
        }
        registers[compare] = old[0];
        if (compare != 30) registers[compare + 1] = old[1];
        jit->SetRegisters(registers);
        jit->SetPC(instruction_pc + 4);
    }

    void emulate_scalar_fp16(std::uint32_t insn) {
        if (instruction_pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        auto vecs = jit->GetVectors();
        const auto get_h = [&](std::uint32_t reg) noexcept -> float {
            return fp16_to_f32(static_cast<std::uint16_t>(vecs[reg][0] & 0xffffULL));
        };
        const auto set_h = [&](std::uint32_t reg, std::uint16_t h) noexcept {
            vecs[reg][0] = h;
            vecs[reg][1] = 0ULL;
            jit->SetVectors(vecs);
        };
        const auto compare_nzcv = [](float a, float b) noexcept -> std::uint32_t {
            if (std::isnan(a) || std::isnan(b)) return 0x30000000U; // C=1, V=1 (unordered)
            if (a == b) return 0x60000000U;                         // Z=1, C=1
            if (a < b) return 0x80000000U;                          // N=1
            return 0x20000000U;                                     // C=1 (greater)
        };

        const std::uint32_t rd = insn & 31U;
        const std::uint32_t rn = (insn >> 5) & 31U;
        const std::uint32_t rm = (insn >> 16) & 31U;

        if ((insn & 0xffe0fc07U) == 0x1ee02000U) {
            // FCMP / FCMPE Hn, Hm|#0.0
            const float a = get_h(rn);
            const float b = ((insn & 0x8U) != 0U) ? 0.0f : get_h(rm);
            const std::uint32_t pstate = (jit->GetPstate() & 0x0fffffffU) | compare_nzcv(a, b);
            jit->SetPstate(pstate);
        } else if ((insn & 0xffe00c10U) == 0x1ee00400U) {
            // FCCMP / FCCMPE Hn, Hm, #nzcv, cond
            const std::uint32_t cond = (insn >> 12) & 0xfU;
            const std::uint32_t pstate = jit->GetPstate();
            const std::uint32_t nzcv = eval_a64_cond(pstate, cond)
                ? compare_nzcv(get_h(rn), get_h(rm))
                : ((insn & 0xfU) << 28U);
            jit->SetPstate((pstate & 0x0fffffffU) | nzcv);
        } else if ((insn & 0xffe07c00U) == 0x1ee04000U) {
            // 1-source FP16: FMOV, FABS, FNEG, FSQRT, FRINT*
            const std::uint32_t opc = (insn >> 15) & 0x3fU;
            const std::uint16_t raw = static_cast<std::uint16_t>(vecs[rn][0] & 0xffffULL);
            const float a = fp16_to_f32(raw);
            std::uint16_t out = raw;
            switch (opc) {
            case 0U: out = raw; break;                                   // FMOV
            case 1U: out = static_cast<std::uint16_t>(raw & 0x7fffU); break; // FABS
            case 2U: out = static_cast<std::uint16_t>(raw ^ 0x8000U); break; // FNEG
            case 3U: out = f32_to_fp16(std::sqrt(a)); break;             // FSQRT
            case 8U: out = f32_to_fp16(std::nearbyint(a)); break;        // FRINTN
            case 9U: out = f32_to_fp16(std::ceil(a)); break;             // FRINTP
            case 10U: out = f32_to_fp16(std::floor(a)); break;           // FRINTM
            case 11U: out = f32_to_fp16(std::trunc(a)); break;           // FRINTZ
            case 12U: out = f32_to_fp16(std::round(a)); break;           // FRINTA
            case 14U:
            case 15U: out = f32_to_fp16(std::nearbyint(a)); break;       // FRINTX / FRINTI
            default: record_stop({StopReason::exception, 0, 0, VmError::none}); return;
            }
            set_h(rd, out);
        } else if ((insn & 0xffe00c00U) == 0x1ee00800U) {
            // 2-source FP16: FMUL, FDIV, FADD, FSUB, FMAX, FMIN, FMAXNM, FMINNM, FNMUL
            const float a = get_h(rn);
            const float b = get_h(rm);
            float res = 0.0f;
            switch ((insn >> 12) & 0xfU) {
            case 0U: res = a * b; break;
            case 1U: res = a / b; break;
            case 2U: res = a + b; break;
            case 3U: res = a - b; break;
            case 4U: res = (std::isnan(a) || std::isnan(b)) ? std::numeric_limits<float>::quiet_NaN() : (a > b ? a : b); break;
            case 5U: res = (std::isnan(a) || std::isnan(b)) ? std::numeric_limits<float>::quiet_NaN() : (a < b ? a : b); break;
            case 6U: res = std::fmax(a, b); break;
            case 7U: res = std::fmin(a, b); break;
            case 8U: res = -(a * b); break;
            default: record_stop({StopReason::exception, 0, 0, VmError::none}); return;
            }
            set_h(rd, f32_to_fp16(res));
        } else if ((insn & 0xffe00c00U) == 0x1ee00c00U) {
            // FCSEL Hd, Hn, Hm, cond
            const std::uint32_t cond = (insn >> 12) & 0xfU;
            const std::uint32_t src = eval_a64_cond(jit->GetPstate(), cond) ? rn : rm;
            set_h(rd, static_cast<std::uint16_t>(vecs[src][0] & 0xffffULL));
        } else if ((insn & 0xffc00000U) == 0x1fc00000U) {
            // FMADD / FMSUB / FNMADD / FNMSUB Hd, Hn, Hm, Ha
            const std::uint32_t ra = (insn >> 10) & 31U;
            const bool o1 = ((insn >> 21) & 1U) != 0U;
            const bool o0 = ((insn >> 15) & 1U) != 0U;
            float a = get_h(rn), b = get_h(rm), c = get_h(ra);
            if (o1) c = -c;
            if (o0 != o1) a = -a;
            set_h(rd, f32_to_fp16(std::fma(a, b, c)));
        } else if ((insn & 0xffe01fe0U) == 0x1ee01000U) {
            // FMOV Hd, #imm8 (VFPExpandImm)
            const std::uint32_t imm8 = (insn >> 13) & 0xffU;
            const std::uint16_t sign = static_cast<std::uint16_t>((imm8 & 0x80U) << 8U);
            const std::uint16_t b6 = static_cast<std::uint16_t>((imm8 >> 6U) & 1U);
            const std::uint16_t exp = static_cast<std::uint16_t>(((b6 ^ 1U) << 4U) | (b6 ? 0x0cU : 0x00U) | ((imm8 >> 4U) & 3U));
            const std::uint16_t frac = static_cast<std::uint16_t>((imm8 & 0xfU) << 6U);
            set_h(rd, static_cast<std::uint16_t>(sign | (exp << 10U) | frac));
        } else if ((insn & 0x7fe0fc00U) == 0x1ee00000U) {
            // FP16 <-> GP integer convert / move
            const bool sf = ((insn >> 31) & 1U) != 0U;
            const std::uint32_t rmode = (insn >> 19) & 3U;
            const std::uint32_t opcode = (insn >> 16) & 7U;
            auto regs = jit->GetRegisters();
            const auto set_gp = [&](std::uint32_t reg, std::uint64_t val) {
                if (reg != 31U) {
                    regs[reg] = sf ? val : (val & 0xffffffffULL);
                    jit->SetRegisters(regs);
                }
            };
            const std::uint64_t src_gp = (rn == 31U) ? 0ULL : (sf ? regs[rn] : (regs[rn] & 0xffffffffULL));
            if (rmode == 0U && opcode == 2U) {
                // SCVTF Hd, Wn/Xn
                const double dv = sf ? static_cast<double>(static_cast<std::int64_t>(src_gp))
                                     : static_cast<double>(static_cast<std::int32_t>(src_gp));
                set_h(rd, f32_to_fp16(static_cast<float>(dv)));
            } else if (rmode == 0U && opcode == 3U) {
                // UCVTF Hd, Wn/Xn
                const double dv = static_cast<double>(src_gp);
                set_h(rd, f32_to_fp16(static_cast<float>(dv)));
            } else if (rmode == 0U && opcode == 6U) {
                // FMOV Wd/Xd, Hn
                set_gp(rd, vecs[rn][0] & 0xffffULL);
            } else if (rmode == 0U && opcode == 7U) {
                // FMOV Hd, Wn/Xn
                set_h(rd, static_cast<std::uint16_t>(src_gp & 0xffffULL));
            } else if (opcode == 0U || opcode == 1U || (rmode == 0U && (opcode == 4U || opcode == 5U))) {
                // FCVT{N,P,M,Z,A}{S,U} Wd/Xd, Hn
                const bool is_unsigned = (opcode & 1U) != 0U;
                float fv = get_h(rn);
                if (opcode >= 4U) fv = std::round(fv);
                else if (rmode == 0U) fv = std::nearbyint(fv);
                else if (rmode == 1U) fv = std::ceil(fv);
                else if (rmode == 2U) fv = std::floor(fv);
                else fv = std::trunc(fv);
                std::uint64_t out = 0ULL;
                if (std::isnan(fv)) {
                    out = 0ULL;
                } else if (is_unsigned) {
                    const double lim = sf ? 18446744073709551616.0 : 4294967296.0;
                    if (fv <= 0.0f) out = 0ULL;
                    else if (static_cast<double>(fv) >= lim) out = sf ? UINT64_MAX : UINT32_MAX;
                    else out = static_cast<std::uint64_t>(fv);
                } else {
                    const double hi = sf ? 9223372036854775808.0 : 2147483648.0;
                    const double lo = -hi;
                    if (static_cast<double>(fv) >= hi) out = sf ? static_cast<std::uint64_t>(INT64_MAX) : static_cast<std::uint64_t>(INT32_MAX);
                    else if (static_cast<double>(fv) <= lo) out = sf ? static_cast<std::uint64_t>(INT64_MIN) : static_cast<std::uint64_t>(static_cast<std::uint32_t>(INT32_MIN));
                    else out = static_cast<std::uint64_t>(static_cast<std::int64_t>(fv));
                }
                set_gp(rd, out);
            } else {
                record_stop({StopReason::exception, 0, 0, VmError::none});
                return;
            }
        } else {
            record_stop({StopReason::exception, 0, 0, VmError::none});
            return;
        }
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_advsimd_fp16(std::uint32_t insn) {
        if (instruction_pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        auto vecs = jit->GetVectors();
        const auto get_lane_raw = [&](std::uint32_t reg, std::uint32_t lane) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((vecs[reg][lane >> 2U] >> ((lane & 3U) * 16U)) & 0xffffULL);
        };
        const auto get_lane = [&](std::uint32_t reg, std::uint32_t lane) noexcept -> float {
            return fp16_to_f32(get_lane_raw(reg, lane));
        };
        const auto fp_max = [](float a, float b) noexcept -> float {
            if (std::isnan(a) || std::isnan(b)) return std::numeric_limits<float>::quiet_NaN();
            if (a == 0.0f && b == 0.0f) return (!std::signbit(a) || !std::signbit(b)) ? 0.0f : -0.0f;
            return a > b ? a : b;
        };
        const auto fp_min = [](float a, float b) noexcept -> float {
            if (std::isnan(a) || std::isnan(b)) return std::numeric_limits<float>::quiet_NaN();
            if (a == 0.0f && b == 0.0f) return (std::signbit(a) || std::signbit(b)) ? -0.0f : 0.0f;
            return a < b ? a : b;
        };
        const auto fp_mulx = [](float a, float b) noexcept -> float {
            if ((a == 0.0f && std::isinf(b)) || (std::isinf(a) && b == 0.0f)) {
                return (std::signbit(a) != std::signbit(b)) ? -2.0f : 2.0f;
            }
            return a * b;
        };

        const std::uint32_t rd = insn & 31U;
        const std::uint32_t rn = (insn >> 5U) & 31U;
        std::array<std::uint64_t, 2> out{0ULL, 0ULL};
        const auto put_lane = [&](std::uint32_t lane, std::uint16_t raw) noexcept {
            out[lane >> 2U] |= static_cast<std::uint64_t>(raw) << ((lane & 3U) * 16U);
        };

        if ((insn & 0x9fc00400U) == 0x0f000000U || (insn & 0xdfc00400U) == 0x5f000000U) {
            // 1. Indexed element (vector & scalar): FMLA/FMLS/FMUL/FMULX
            const bool is_scalar = ((insn & 0x10000000U) != 0U);
            const std::uint32_t lanes = is_scalar ? 1U : (((insn >> 30U) & 1U) ? 8U : 4U);
            const std::uint32_t u = (insn >> 29U) & 1U;
            const std::uint32_t opc = (insn >> 12U) & 0xfU;
            const std::uint32_t rm = (insn >> 16U) & 0xfU;
            const std::uint32_t idx =
                (((insn >> 11U) & 1U) << 2U) | (((insn >> 21U) & 1U) << 1U) | ((insn >> 20U) & 1U);
            const float elem = get_lane(rm, idx);
            for (std::uint32_t i = 0U; i < lanes; ++i) {
                const float a = get_lane(rn, i);
                float res = 0.0f;
                if (u == 0U && opc == 1U) res = std::fma(a, elem, get_lane(rd, i));       // FMLA
                else if (u == 0U && opc == 5U) res = std::fma(-a, elem, get_lane(rd, i)); // FMLS
                else if (u == 0U && opc == 9U) res = a * elem;                            // FMUL
                else if (u == 1U && opc == 9U) res = fp_mulx(a, elem);                    // FMULX
                else { record_stop({StopReason::exception, 0, 0, VmError::none}); return; }
                put_lane(i, f32_to_fp16(res));
            }
        } else if ((insn & 0xbff8fc00U) == 0x0f00fc00U) {
            // 2. Modified immediate: FMOV Vd.4h/.8h, #imm8
            const std::uint32_t lanes = ((insn >> 30U) & 1U) ? 8U : 4U;
            const std::uint32_t imm8 = (((insn >> 16U) & 7U) << 5U) | ((insn >> 5U) & 0x1fU);
            const std::uint16_t sign = static_cast<std::uint16_t>((imm8 & 0x80U) << 8U);
            const std::uint16_t b6 = static_cast<std::uint16_t>((imm8 >> 6U) & 1U);
            const std::uint16_t exp = static_cast<std::uint16_t>(((b6 ^ 1U) << 4U) | (b6 ? 0x0cU : 0x00U) | ((imm8 >> 4U) & 3U));
            const std::uint16_t frac = static_cast<std::uint16_t>((imm8 & 0xfU) << 6U);
            const std::uint16_t h = static_cast<std::uint16_t>(sign | (exp << 10U) | frac);
            for (std::uint32_t i = 0U; i < lanes; ++i) put_lane(i, h);
        } else if ((insn & 0x9f60c400U) == 0x0e400400U || (insn & 0xdf60c400U) == 0x5e400400U) {
            // 3. Three-same FP16 (vector & scalar)
            const bool is_scalar = ((insn & 0x10000000U) != 0U);
            const std::uint32_t lanes = is_scalar ? 1U : (((insn >> 30U) & 1U) ? 8U : 4U);
            const std::uint32_t u = (insn >> 29U) & 1U;
            const std::uint32_t a_bit = (insn >> 23U) & 1U;
            const std::uint32_t rm = (insn >> 16U) & 31U;
            const std::uint32_t opc = (insn >> 11U) & 7U;
            const std::uint32_t key = (u << 4U) | (a_bit << 3U) | opc;

            const auto pair_elem = [&](std::uint32_t p) noexcept -> float {
                return (p < lanes) ? get_lane(rn, p) : get_lane(rm, p - lanes);
            };
            for (std::uint32_t i = 0U; i < lanes; ++i) {
                const float x = get_lane(rn, i);
                const float y = get_lane(rm, i);
                std::uint16_t raw = 0U;
                switch (key) {
                case 0x00U: raw = f32_to_fp16(std::fmax(x, y)); break;                                  // FMAXNM
                case 0x01U: raw = f32_to_fp16(std::fma(x, y, get_lane(rd, i))); break;                  // FMLA
                case 0x02U: raw = f32_to_fp16(x + y); break;                                            // FADD
                case 0x03U: raw = f32_to_fp16(fp_mulx(x, y)); break;                                    // FMULX
                case 0x04U: raw = (x == y) ? 0xffffU : 0U; break;                                       // FCMEQ
                case 0x06U: raw = f32_to_fp16(fp_max(x, y)); break;                                     // FMAX
                case 0x07U: {                                                                           // FRECPS
                    const float p = ((x == 0.0f && std::isinf(y)) || (std::isinf(x) && y == 0.0f)) ? 0.0f : (x * y);
                    raw = f32_to_fp16(2.0f - p);
                    break;
                }
                case 0x08U: raw = f32_to_fp16(std::fmin(x, y)); break;                                  // FMINNM
                case 0x09U: raw = f32_to_fp16(std::fma(-x, y, get_lane(rd, i))); break;                 // FMLS
                case 0x0aU: raw = f32_to_fp16(x - y); break;                                            // FSUB
                case 0x0eU: raw = f32_to_fp16(fp_min(x, y)); break;                                     // FMIN
                case 0x0fU: {                                                                           // FRSQRTS
                    const float p = ((x == 0.0f && std::isinf(y)) || (std::isinf(x) && y == 0.0f)) ? 0.0f : (x * y);
                    raw = f32_to_fp16((3.0f - p) * 0.5f);
                    break;
                }
                case 0x10U: raw = f32_to_fp16(std::fmax(pair_elem(2U * i), pair_elem(2U * i + 1U))); break; // FMAXNMP
                case 0x12U: raw = f32_to_fp16(pair_elem(2U * i) + pair_elem(2U * i + 1U)); break;       // FADDP
                case 0x13U: raw = f32_to_fp16(x * y); break;                                            // FMUL
                case 0x14U: raw = (x >= y) ? 0xffffU : 0U; break;                                       // FCMGE
                case 0x15U: raw = (std::fabs(x) >= std::fabs(y)) ? 0xffffU : 0U; break;                 // FACGE
                case 0x16U: raw = f32_to_fp16(fp_max(pair_elem(2U * i), pair_elem(2U * i + 1U))); break;// FMAXP
                case 0x17U: raw = f32_to_fp16(x / y); break;                                            // FDIV
                case 0x18U: raw = f32_to_fp16(std::fmin(pair_elem(2U * i), pair_elem(2U * i + 1U))); break; // FMINNMP
                case 0x1aU: raw = f32_to_fp16(std::fabs(x - y)); break;                                 // FABD
                case 0x1cU: raw = (x > y) ? 0xffffU : 0U; break;                                        // FCMGT
                case 0x1dU: raw = (std::fabs(x) > std::fabs(y)) ? 0xffffU : 0U; break;                  // FACGT
                case 0x1eU: raw = f32_to_fp16(fp_min(pair_elem(2U * i), pair_elem(2U * i + 1U))); break;// FMINP
                default: record_stop({StopReason::exception, 0, 0, VmError::none}); return;
                }
                put_lane(i, raw);
            }
        } else if ((insn & 0x9f7e0c00U) == 0x0e780800U || (insn & 0xdf7e0c00U) == 0x5e780800U) {
            // 4. Two-reg misc FP16 (vector & scalar)
            const bool is_scalar = ((insn & 0x10000000U) != 0U);
            const std::uint32_t lanes = is_scalar ? 1U : (((insn >> 30U) & 1U) ? 8U : 4U);
            const std::uint32_t u = (insn >> 29U) & 1U;
            const std::uint32_t a_bit = (insn >> 23U) & 1U;
            const std::uint32_t opc = (insn >> 12U) & 0x1fU;
            const std::uint32_t key = (u << 6U) | (a_bit << 5U) | opc;

            const auto cvt_f_to_i16 = [](float fv, bool is_unsigned) noexcept -> std::uint16_t {
                if (std::isnan(fv)) return 0U;
                if (is_unsigned) {
                    if (fv <= 0.0f) return 0U;
                    if (fv >= 65535.0f) return 65535U;
                    return static_cast<std::uint16_t>(fv);
                }
                if (fv >= 32767.0f) return static_cast<std::uint16_t>(32767);
                if (fv <= -32768.0f) return static_cast<std::uint16_t>(static_cast<std::int16_t>(-32768));
                return static_cast<std::uint16_t>(static_cast<std::int16_t>(fv));
            };

            for (std::uint32_t i = 0U; i < lanes; ++i) {
                const std::uint16_t r_in = get_lane_raw(rn, i);
                const float x = fp16_to_f32(r_in);
                std::uint16_t raw = 0U;
                switch (key) {
                case 0x18U: raw = f32_to_fp16(std::nearbyint(x)); break;                                // FRINTN
                case 0x19U: raw = f32_to_fp16(std::floor(x)); break;                                    // FRINTM
                case 0x1aU: raw = cvt_f_to_i16(std::nearbyint(x), false); break;                        // FCVTNS
                case 0x1bU: raw = cvt_f_to_i16(std::floor(x), false); break;                            // FCVTMS
                case 0x1cU: raw = cvt_f_to_i16(std::round(x), false); break;                            // FCVTAS
                case 0x1dU: raw = f32_to_fp16(static_cast<float>(static_cast<std::int16_t>(r_in))); break; // SCVTF
                case 0x2cU: raw = (x > 0.0f) ? 0xffffU : 0U; break;                                     // FCMGT #0
                case 0x2dU: raw = (x == 0.0f) ? 0xffffU : 0U; break;                                    // FCMEQ #0
                case 0x2eU: raw = (x < 0.0f) ? 0xffffU : 0U; break;                                     // FCMLT #0
                case 0x2fU: raw = static_cast<std::uint16_t>(r_in & 0x7fffU); break;                    // FABS
                case 0x38U: raw = f32_to_fp16(std::ceil(x)); break;                                     // FRINTP
                case 0x39U: raw = f32_to_fp16(std::trunc(x)); break;                                    // FRINTZ
                case 0x3aU: raw = cvt_f_to_i16(std::ceil(x), false); break;                             // FCVTPS
                case 0x3bU: raw = cvt_f_to_i16(std::trunc(x), false); break;                            // FCVTZS
                case 0x3dU: raw = f32_to_fp16(1.0f / x); break;                                         // FRECPE
                case 0x3fU: {                                                                           // FRECPX (scalar)
                    if (std::isnan(x) || std::isinf(x) || x == 0.0f) {
                        raw = r_in;
                    } else {
                        const std::uint16_t sign = static_cast<std::uint16_t>(r_in & 0x8000U);
                        const std::uint16_t exp = static_cast<std::uint16_t>((r_in >> 10U) & 0x1fU);
                        const std::uint16_t inv_exp = static_cast<std::uint16_t>(exp > 30U ? 0U : (30U - exp));
                        raw = static_cast<std::uint16_t>(sign | (inv_exp << 10U));
                    }
                    break;
                }
                case 0x58U: raw = f32_to_fp16(std::round(x)); break;                                    // FRINTA
                case 0x59U: raw = f32_to_fp16(std::nearbyint(x)); break;                                // FRINTX
                case 0x5aU: raw = cvt_f_to_i16(std::nearbyint(x), true); break;                         // FCVTNU
                case 0x5bU: raw = cvt_f_to_i16(std::floor(x), true); break;                             // FCVTMU
                case 0x5cU: raw = cvt_f_to_i16(std::round(x), true); break;                             // FCVTAU
                case 0x5dU: raw = f32_to_fp16(static_cast<float>(r_in)); break;                         // UCVTF
                case 0x6cU: raw = (x >= 0.0f) ? 0xffffU : 0U; break;                                    // FCMGE #0
                case 0x6dU: raw = (x <= 0.0f) ? 0xffffU : 0U; break;                                    // FCMLE #0
                case 0x6fU: raw = static_cast<std::uint16_t>(r_in ^ 0x8000U); break;                    // FNEG
                case 0x79U: raw = f32_to_fp16(std::nearbyint(x)); break;                                // FRINTI
                case 0x7aU: raw = cvt_f_to_i16(std::ceil(x), true); break;                              // FCVTPU
                case 0x7bU: raw = cvt_f_to_i16(std::trunc(x), true); break;                             // FCVTZU
                case 0x7dU: raw = f32_to_fp16(x < 0.0f ? std::numeric_limits<float>::quiet_NaN() : (1.0f / std::sqrt(x))); break; // FRSQRTE
                case 0x7fU: raw = f32_to_fp16(std::sqrt(x)); break;                                     // FSQRT
                default: record_stop({StopReason::exception, 0, 0, VmError::none}); return;
                }
                put_lane(i, raw);
            }
        } else if ((insn & 0xbf7fcc00U) == 0x0e30c800U) {
            // 5. Across-lanes FP16: FMAXNMV/FMINNMV/FMAXV/FMINV
            const std::uint32_t lanes = ((insn >> 30U) & 1U) ? 8U : 4U;
            const bool is_min = ((insn >> 23U) & 1U) != 0U;
            const bool is_nm = (((insn >> 12U) & 0xfU) == 0xcU);
            float acc = get_lane(rn, 0U);
            for (std::uint32_t i = 1U; i < lanes; ++i) {
                const float v = get_lane(rn, i);
                if (is_nm) acc = is_min ? std::fmin(acc, v) : std::fmax(acc, v);
                else acc = is_min ? fp_min(acc, v) : fp_max(acc, v);
            }
            put_lane(0U, f32_to_fp16(acc));
        } else {
            record_stop({StopReason::exception, 0, 0, VmError::none});
            return;
        }

        vecs[rd] = out;
        jit->SetVectors(vecs);
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_lrcpc2_mem(std::uint32_t insn) {
        if (instruction_pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        const std::uint32_t size = (insn >> 30U) & 3U;
        const std::uint32_t opc = (insn >> 22U) & 3U;
        const auto imm9 = std::bit_cast<std::int32_t>(insn << 11U) >> 23;
        const std::uint32_t rn = (insn >> 5U) & 31U;
        const std::uint32_t rt = insn & 31U;
        const auto base = rn == 31U ? jit->GetSP() : jit->GetRegister(rn);
        if (rn == 31U && (base & 15U) != 0U) {
            record_memory_fault(VmError::unaligned, base);
            return;
        }
        const std::uint64_t addr = base + static_cast<std::uint64_t>(imm9);
        // Guest execution is serialized. Match LDAPR's natural alignment
        // requirement on the effective address, independently of SP alignment.
        const auto width = 1U << size;
        if ((addr & (width - 1U)) != 0) {
            record_memory_fault(VmError::unaligned, addr);
            return;
        }
        if (opc == 0U) {
            const auto val = rt == 31U ? 0ULL : jit->GetRegister(rt);
            switch (size) {
            case 0U: MemoryWrite8(addr, static_cast<std::uint8_t>(val)); break;
            case 1U: MemoryWrite16(addr, static_cast<std::uint16_t>(val)); break;
            case 2U: MemoryWrite32(addr, static_cast<std::uint32_t>(val)); break;
            case 3U: MemoryWrite64(addr, val); break;
            default: break;
            }
            if (pending_result) return;
            clear_exclusive_state();
        } else {
            std::uint64_t raw = 0ULL;
            switch (size) {
            case 0U: raw = MemoryRead8(addr); break;
            case 1U: raw = MemoryRead16(addr); break;
            case 2U: raw = MemoryRead32(addr); break;
            case 3U: raw = MemoryRead64(addr); break;
            default: break;
            }
            if (pending_result) return;
            if (opc >= 2U) {
                const auto sign = std::uint64_t{1} << (width * 8U - 1U);
                raw = (raw ^ sign) - sign;
                if (opc == 3U) raw &= UINT32_MAX; // A W write clears the high half of X.
            }
            if (rt != 31U) jit->SetRegister(rt, raw);
        }
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_setf_flagm(std::uint32_t insn) {
        if (instruction_pc > std::numeric_limits<std::uint64_t>::max() - 4U) {
            record_stop({StopReason::backend_error, 0, 0, VmError::none});
            return;
        }
        const bool is16 = ((insn >> 14U) & 1U) != 0U;
        const std::uint32_t rn = (insn >> 5U) & 31U;
        const std::uint32_t val = rn == 31U ? 0U : static_cast<std::uint32_t>(jit->GetRegister(rn));
        const unsigned msb = is16 ? 15U : 7U;
        const std::uint32_t low_mask = is16 ? 0xffffU : 0xffU;
        const std::uint32_t n = (val >> msb) & 1U;
        const std::uint32_t z = ((val & low_mask) == 0U) ? 1U : 0U;
        const std::uint32_t v = ((val >> (msb + 1U)) ^ (val >> msb)) & 1U;
        const std::uint32_t pstate = (jit->GetPstate() & ~0xd0000000U) | (n << 31U) | (z << 30U) | (v << 28U);
        jit->SetPstate(pstate);
        jit->SetPC(instruction_pc + 4U);
    }

    // The JIT models cumulative exceptions. Disable trap enables for its
    // software FP helpers, which otherwise assert on guest-controlled FPCR.
    [[nodiscard]] Dynarmic::FP::FPCR arithmetic_fpcr() const {
        return Dynarmic::FP::FPCR{jit->GetFpcr() & 0x03c80000U}; // DN, FZ, RMode, FZ16
    }

    void emulate_frintts(std::uint32_t insn) {
        const bool scalar = (insn & (1U << 28)) != 0;
        const bool is_double = (insn & (1U << 22)) != 0;
        const bool int64 = (insn & (1U << (scalar ? 16 : 12))) != 0;
        const bool use_fpcr = (insn & (1U << (scalar ? 15 : 29))) != 0;
        const auto fpcr = arithmetic_fpcr();
        const auto mode = use_fpcr ? fpcr.RMode() : Dynarmic::FP::RoundingMode::TowardsZero;
        auto status = jit->GetFpsr();
        const auto round_lane = [&]<typename UInt, typename Float>(UInt raw, Float limit) {
            Dynarmic::FP::FPSR lane_status;
            const auto bits = static_cast<UInt>(Dynarmic::FP::FPRoundInt(raw, fpcr, mode, true, lane_status));
            const auto value = std::bit_cast<Float>(bits);
            // FPRoundIntN checks the rounded value. An invalid lane raises
            // IOC instead of IXC, without losing a previous lane's flags.
            if (!(value >= -limit && value < limit)) {
                status |= 1U;
                return std::bit_cast<UInt>(-limit);
            }
            status |= lane_status.Value();
            return bits;
        };
        const auto source = jit->GetVector((insn >> 5) & 31U);
        Dynarmic::A64::Vector out{};
        const unsigned lanes = scalar ? 1U : is_double ? 2U : (insn & (1U << 30)) ? 4U : 2U;
        for (unsigned i = 0; i < lanes; ++i) {
            if (is_double) {
                out[i] = round_lane(source[i], int64 ? 0x1p63 : 0x1p31);
            } else {
                const auto shift = (i & 1U) * 32U;
                const auto raw = static_cast<std::uint32_t>(source[i / 2] >> shift);
                const auto bits = round_lane(raw, int64 ? 0x1p63f : 0x1p31f);
                out[i / 2] |= std::uint64_t{bits} << shift;
            }
        }
        jit->SetFpsr(status);
        jit->SetVector(insn & 31U, out);
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_fhm_fmlal(std::uint32_t insn) {
        const auto fpcr = arithmetic_fpcr();
        Dynarmic::FP::FPSR fpsr{jit->GetFpsr()};
        const auto widen = [&](const Dynarmic::A64::Vector& v, unsigned lane) {
            const auto h = static_cast<std::uint16_t>(v[lane / 4] >> ((lane % 4) * 16));
            const auto sign = (std::uint32_t{h} & 0x8000U) << 16;
            if ((h & 0x7c00U) == 0 && fpcr.FZ16()) return sign;
            // Preserve signaling NaNs until all three operands participate in FPMulAdd.
            if ((h & 0x7c00U) == 0x7c00U) return sign | 0x7f800000U | ((h & 0x3ffU) << 13);
            return std::bit_cast<std::uint32_t>(fp16_to_f32(h));
        };
        const std::uint32_t rd = insn & 31U;
        const std::uint32_t rn = (insn >> 5U) & 31U;
        const bool q = ((insn >> 30U) & 1U) != 0U;
        const bool is_high = ((insn >> 29U) & 1U) != 0U;
        const std::uint32_t lanes = q ? 4U : 2U;
        const std::uint32_t base_lane = is_high ? lanes : 0U;
        const bool is_elem = ((insn & 0x01000000U) != 0U);
        const bool is_sub = is_elem ? (((insn >> 14U) & 1U) != 0U) : (((insn >> 23U) & 1U) != 0U);
        const std::uint32_t rm = is_elem ? ((insn >> 16U) & 0xfU) : ((insn >> 16U) & 31U);
        const std::uint32_t elem_idx =
            (((insn >> 11U) & 1U) << 2U) | (((insn >> 21U) & 1U) << 1U) | ((insn >> 20U) & 1U);
        const auto lhs = jit->GetVector(rn);
        const auto rhs = jit->GetVector(rm);
        const auto addend = jit->GetVector(rd);
        Dynarmic::A64::Vector out{};
        for (std::uint32_t i = 0U; i < lanes; ++i) {
            const auto a = widen(lhs, base_lane + i) ^ (is_sub ? 0x80000000U : 0U);
            const auto b = widen(rhs, is_elem ? elem_idx : base_lane + i);
            const auto shift = (i & 1U) * 32U;
            const auto acc = static_cast<std::uint32_t>(addend[i / 2] >> shift);
            const auto result = Dynarmic::FP::FPMulAdd(acc, a, b, fpcr, fpsr);
            out[i / 2] |= std::uint64_t{result} << shift;
        }
        jit->SetFpsr(fpsr.Value());
        jit->SetVector(rd, out);
        jit->SetPC(instruction_pc + 4U);
    }

    void emulate_scalar_lse(std::uint32_t instruction) {
        const std::size_t size = std::size_t{1} << (instruction >> 30);
        const auto operand_mask = UINT64_MAX >> (64 - size * 8);
        const auto source = (instruction >> 16) & 31U;
        const auto base = (instruction >> 5) & 31U;
        const auto target = instruction & 31U;
        const bool compare_swap = (instruction & 0x3fa07c00U) == 0x08a07c00U;
        const bool acquire_load = (instruction & 0x3ffffc00U) == 0x38bfc000U;
        auto registers = jit->GetRegisters();
        const auto register_value = [&](unsigned index) {
            return index == 31 ? 0 : registers[index] & operand_mask;
        };
        const auto address = base == 31 ? jit->GetSP() : registers[base];
        if ((address & (size - 1)) != 0 || (base == 31 && (address & 15U) != 0)) {
            record_memory_fault(VmError::unaligned, address);
            return;
        }
        if (!acquire_load) {
            const auto writable = active_memory().probe_write(data_address(address), size);
            if (!writable) {
                record_memory_fault(writable.error, address);
                return;
            }
        }
        std::array<std::byte, 8> bytes{};
        auto operand = std::span(bytes).first(size);
        const auto read = active_memory().read(data_address(address), operand);
        if (!read) {
            record_memory_fault(read.error, address);
            return;
        }

        const auto old = decode_little_endian<std::uint64_t>(bytes);
        const auto argument = register_value(source);
        std::uint64_t replacement = register_value(target);
        if (!compare_swap && !acquire_load) {
            const auto sign = (operand_mask >> 1) + 1;
            switch ((instruction >> 12) & 15U) {
            case 0: replacement = old + argument; break;
            case 1: replacement = old & ~argument; break;
            case 2: replacement = old ^ argument; break;
            case 3: replacement = old | argument; break;
            case 4: replacement = (old ^ sign) > (argument ^ sign) ? old : argument; break;
            case 5: replacement = (old ^ sign) < (argument ^ sign) ? old : argument; break;
            case 6: replacement = old > argument ? old : argument; break;
            case 7: replacement = old < argument ? old : argument; break;
            case 8: replacement = argument; break;
            }
        }
        // Guest contexts are serialized at instruction boundaries. Acquire and
        // release variants use the same indivisible guest-memory operation.
        if (!acquire_load && (!compare_swap || old == argument)) {
            bytes = encode_little_endian(replacement);
            const auto written = active_memory().write(data_address(address), operand);
            if (!written) {
                record_memory_fault(written.error, address);
                return;
            }
            clear_exclusive_state();
        }
        const auto destination = compare_swap ? source : target;
        if (destination != 31) {
            registers[destination] = old;
            jit->SetRegisters(registers);
        }
        jit->SetPC(instruction_pc + 4);
    }

    [[nodiscard]] PauthDispatch emulate_pointer_auth_instruction(std::uint32_t instruction) {
        if (!pointer_auth.has_value()) {
            return PauthDispatch::failed;
        }

        if (jit->GetPC() > std::numeric_limits<std::uint64_t>::max() - 4U) {
            return PauthDispatch::failed;
        }

        // Hot-path ARM64e prologue/epilogue PAC instructions only touch x30 and sp.
        if (instruction == kPaciasp || instruction == kPacibsp) {
            const auto key = instruction == kPaciasp ? PointerAuthKey::instruction_a : PointerAuthKey::instruction_b;
            const auto result = pointer_auth->sign(jit->GetRegister(30), key, jit->GetSP());
            if (!result) {
                return PauthDispatch::failed;
            }
            jit->SetRegister(30, result.pointer);
            jit->SetPC(jit->GetPC() + 4U);
            return PauthDispatch::executed;
        }
        if (instruction == kAutiasp || instruction == kAutibsp) {
            const auto key = instruction == kAutiasp ? PointerAuthKey::instruction_a : PointerAuthKey::instruction_b;
            const auto result = pointer_auth->authenticate(jit->GetRegister(30), key, jit->GetSP());
            if (!result) {
                return PauthDispatch::failed;
            }
            jit->SetRegister(30, result.pointer);
            jit->SetPC(jit->GetPC() + 4U);
            return PauthDispatch::executed;
        }
        if (instruction == 0xd65f0bffU || instruction == 0xd65f0fffU) { // RETAA / RETAB
            const auto key = (instruction & 0x400U) == 0 ? PointerAuthKey::instruction_a : PointerAuthKey::instruction_b;
            const auto verified = pointer_auth->authenticate(jit->GetRegister(30), key, jit->GetSP());
            if (!verified || (verified.pointer & 3U) != 0) {
                return PauthDispatch::failed;
            }
            jit->SetPC(verified.pointer);
            return PauthDispatch::executed;
        }

        auto registers = jit->GetRegisters();
        const std::uint64_t sp = jit->GetSP();
        std::uint64_t next_pc = jit->GetPC() + 4U;

        auto sign_register = [&](std::size_t index, PointerAuthKey key, std::uint64_t modifier) {
            const PointerAuthResult result = pointer_auth->sign(registers[index], key, modifier);
            if (!result) {
                return false;
            }
            registers[index] = result.pointer;
            return true;
        };

        auto authenticate_register =
            [&](std::size_t index, PointerAuthKey key, std::uint64_t modifier) {
                const PointerAuthResult result =
                    pointer_auth->authenticate(registers[index], key, modifier);
                if (!result) {
                    return false;
                }
                registers[index] = result.pointer;
                return true;
            };

        bool success = false;
        switch (instruction) {
        case kPacia1716:
            success = sign_register(17, PointerAuthKey::instruction_a, registers[16]);
            break;
        case kPacib1716:
            success = sign_register(17, PointerAuthKey::instruction_b, registers[16]);
            break;
        case kAutia1716:
            success = authenticate_register(17, PointerAuthKey::instruction_a, registers[16]);
            break;
        case kAutib1716:
            success = authenticate_register(17, PointerAuthKey::instruction_b, registers[16]);
            break;
        case kPaciaz:
            success = sign_register(30, PointerAuthKey::instruction_a, 0);
            break;
        case kPaciasp:
            success = sign_register(30, PointerAuthKey::instruction_a, sp);
            break;
        case kPacibz:
            success = sign_register(30, PointerAuthKey::instruction_b, 0);
            break;
        case kPacibsp:
            success = sign_register(30, PointerAuthKey::instruction_b, sp);
            break;
        case kAutiaz:
            success = authenticate_register(30, PointerAuthKey::instruction_a, 0);
            break;
        case kAutiasp:
            success = authenticate_register(30, PointerAuthKey::instruction_a, sp);
            break;
        case kAutibz:
            success = authenticate_register(30, PointerAuthKey::instruction_b, 0);
            break;
        case kAutibsp:
            success = authenticate_register(30, PointerAuthKey::instruction_b, sp);
            break;
        case kXpaclri:
            registers[30] = PointerAuthenticator::strip(registers[30]);
            success = true;
            break;
        default: {
            const auto destination = instruction & 31U;
            const auto modifier_register = (instruction >> 5) & 31U;
            if (is_pacga(instruction)) {
                const auto source = (instruction >> 5) & 31U;
                const auto modifier = (instruction >> 16) & 31U;
                if (destination != 31) {
                    registers[destination] = pointer_auth->generic_code(
                        source == 31 ? 0 : registers[source], modifier == 31 ? sp : registers[modifier]);
                }
                success = true;
            } else if (is_register_pointer_auth(instruction)) {
                constexpr std::uint32_t strip_opcode = 0xdac14000U;
                const auto opcode = instruction & 0xfffffc00U;
                const auto key = static_cast<PointerAuthKey>((instruction >> 10) & 3U);
                const auto modifier = (instruction & 0x2000U) != 0 ? 0 :
                    (modifier_register == 31 ? sp : registers[modifier_register]);
                if (destination == 31) {
                    success = opcode >= strip_opcode || (instruction & 0x1000U) == 0 ||
                        static_cast<bool>(pointer_auth->authenticate(0, key, modifier));
                } else if (opcode >= strip_opcode) {
                    const auto value = registers[destination];
                    registers[destination] = opcode == strip_opcode
                        ? PointerAuthenticator::strip(value) : PointerAuthenticator::strip_data(value);
                    success = true;
                } else if ((instruction & 0x1000U) != 0) {
                    success = authenticate_register(destination, key, modifier);
                } else {
                    success = sign_register(destination, key, modifier);
                }
            } else if (is_authenticated_branch(instruction)) {
                const bool returns = (instruction & ~0x400U) == 0xd65f0bffU;
                const auto key = (instruction & 0x400U) == 0 ? PointerAuthKey::instruction_a : PointerAuthKey::instruction_b;
                const auto modifier = returns ? sp : (instruction & 0x01000000U) == 0 ? 0 :
                    (destination == 31 ? sp : registers[destination]);
                const auto target = returns ? registers[30] : (modifier_register == 31 ? 0 : registers[modifier_register]);
                const auto verified = pointer_auth->authenticate(target, key, modifier);
                if (verified && (verified.pointer & 3U) == 0) {
                    if (!returns && (instruction & 0x00200000U) != 0) {
                        registers[30] = next_pc;
                    }
                    next_pc = verified.pointer;
                    success = true;
                }
            } else {
                return PauthDispatch::not_pauth;
            }
            break;
        }
        }

        if (!success) {
            return PauthDispatch::failed;
        }
        jit->SetRegisters(registers);
        jit->SetPC(next_pc);
        return PauthDispatch::executed;
    }

    template <typename T>
    [[nodiscard]] T read_scalar(Dynarmic::A64::VAddr vaddr) {
        std::array<std::byte, sizeof(T)> bytes{};
        const VmResult result = active_memory().read(data_address(vaddr), bytes);
        if (!result) {
            record_memory_fault(result.error, vaddr, Dynarmic::HaltReason::MemoryAbort);
            return {};
        }
        return decode_little_endian<T>(bytes);
    }

    template <typename T>
    void write_scalar(Dynarmic::A64::VAddr vaddr, T value) {
        const auto bytes = encode_little_endian<T>(value);
        write_bytes(vaddr, bytes);
    }

    template <typename T>
    [[nodiscard]] bool write_exclusive(Dynarmic::A64::VAddr vaddr, T value, T expected) {
        // Use Dynarmic's memory-abort path so emitters that support it stop
        // before writing STXR's status register on a VM fault.
        constexpr auto abort = Dynarmic::HaltReason::MemoryAbort;
        const auto expected_bytes = encode_little_endian(expected);
        std::array<std::byte, expected_bytes.size()> current{};
        const VmResult writable = active_memory().probe_write(data_address(vaddr), current.size());
        if (!writable) {
            record_memory_fault(writable.error, vaddr, abort);
            return false;
        }
        // Dynarmic checked the reservation and supplied the loaded value. The
        // compare and full-width write are serialized by the guest scheduler.
        const VmResult read = active_memory().read(data_address(vaddr), current);
        if (!read) {
            // A now write-only range can fail spuriously. The internal
            // comparison should not turn a permitted store into a read fault.
            if (read.error != VmError::protection) {
                record_memory_fault(read.error, vaddr, abort);
            }
            return false;
        }
        if (current != expected_bytes) {
            return false;
        }
        const VmResult written = active_memory().write(data_address(vaddr), encode_little_endian(value));
        if (!written) {
            record_memory_fault(written.error, vaddr, abort);
            return false;
        }
        if (in_block_run && active_memory().code_generation() != observed_code_generation) {
            observed_code_generation = active_memory().code_generation();
            jit->InvalidateCacheRange(data_address(vaddr), std::max<std::size_t>(expected_bytes.size(), 1U));
            code_generation_halted = true;
        }
        return true;
    }

    template <std::size_t N>
    void write_bytes(Dynarmic::A64::VAddr vaddr, const std::array<std::byte, N>& bytes) {
        const VmResult result = active_memory().write(data_address(vaddr), bytes);
        if (!result) {
            record_memory_fault(result.error, vaddr, Dynarmic::HaltReason::MemoryAbort);
            return;
        }
        if (in_block_run && active_memory().code_generation() != observed_code_generation) {
            observed_code_generation = active_memory().code_generation();
            jit->InvalidateCacheRange(data_address(vaddr), std::max<std::size_t>(N, 1U));
            code_generation_halted = true;
        }
    }

    [[nodiscard]] GuestAddressSpace& active_memory() {
        return *address_space;
    }

    void record_memory_fault(VmError error, std::uint64_t address,
                             Dynarmic::HaltReason halt = Dynarmic::HaltReason::UserDefined1) {
        record_stop({StopReason::memory_fault, 0, 0, error,
                     ExecutionMemoryFault{instruction_pc, address}}, halt);
    }

    void record_stop(ExecutionResult result, Dynarmic::HaltReason halt = Dynarmic::HaltReason::UserDefined1) {
        if (!pending_result.has_value()) {
            pending_result = result;
        }
        if (jit && jit->IsExecuting()) {
            jit->HaltExecution(halt);
        }
    }

    void copy_state_to_jit(const CpuState& state) {
        tpidrro_el0 = state.tpidrro_el0;
        jit->SetRegisters(state.x);
        jit->SetSP(state.sp);
        jit->SetPC(state.pc);
        jit->SetPstate(state.pstate);
        jit->SetFpcr(state.fpcr);
        jit->SetFpsr(state.fpsr);

        std::array<Dynarmic::A64::Vector, 32> vectors{};
        for (std::size_t i = 0; i < vectors.size(); ++i) {
            vectors[i] = {state.vectors[i].low, state.vectors[i].high};
        }
        jit->SetVectors(vectors);
    }

    void copy_state_from_jit(CpuState& state) const {
        state.x = jit->GetRegisters();
        state.sp = jit->GetSP();
        state.pc = jit->GetPC();
        state.tpidrro_el0 = tpidrro_el0;
        state.pstate = jit->GetPstate();
        state.fpcr = jit->GetFpcr();
        state.fpsr = jit->GetFpsr();

        const auto vectors = jit->GetVectors();
        for (std::size_t i = 0; i < vectors.size(); ++i) {
            state.vectors[i] = {vectors[i][0], vectors[i][1]};
        }
    }

    GuestAddressSpace* address_space{};
    const CpuState* last_cpu{};
    CpuCounterSource* counter_source{};
    std::optional<ExecutionResult> pending_result;
    std::optional<PointerAuthenticator> pointer_auth;
    std::uint64_t tpidrro_el0{};
    std::uint64_t instruction_pc{};
    bool in_block_run{};
    bool fault_pc_exact{};
    bool code_generation_halted{};
    std::uint64_t run_ticks_executed{};
    std::uint64_t run_ticks_limit{};
    Dynarmic::ExclusiveMonitor exclusive_monitor{1};
    std::unique_ptr<Dynarmic::A64::Jit> jit;
};

DynarmicBackend::DynarmicBackend() : impl_(std::make_unique<Impl>()) {}
DynarmicBackend::DynarmicBackend(PointerAuthKeySet pointer_auth_keys)
    : DynarmicBackend(PointerAuthenticator(pointer_auth_keys)) {}
DynarmicBackend::DynarmicBackend(PointerAuthenticator authenticator)
    : impl_(std::make_unique<Impl>(authenticator)) {}
DynarmicBackend::~DynarmicBackend() = default;
DynarmicBackend::DynarmicBackend(DynarmicBackend&&) noexcept = default;
DynarmicBackend& DynarmicBackend::operator=(DynarmicBackend&&) noexcept = default;

void DynarmicBackend::clear_exclusive_reservation() noexcept {
    impl_->clear_exclusive_state();
}

ExecutionResult DynarmicBackend::run(
    CpuState& state,
    GuestAddressSpace& address_space,
    std::uint64_t instruction_budget) {
    return impl_->run(state, address_space, instruction_budget);
}

ExecutionResult DynarmicBackend::run_with_counter(
    CpuState& state, GuestAddressSpace& address_space,
    std::uint64_t instruction_budget, CpuCounterSource& counter) {
    return impl_->run(state, address_space, instruction_budget, &counter);
}

} // namespace macosarm
