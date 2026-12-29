// Frontends and IR optimisation passes without executing anything.
// Byte 0 selects: 0 = A64 single instruction, 1 = A32 ARM single, 2 = A32 Thumb single,
// 3 = A64 whole-block Translate over the input as memory. Bytes 1..8 are the PC/FPCR seed.
#include <cstring>
#include <string>

#include "dynarmic/frontend/A32/a32_location_descriptor.h"
#include "dynarmic/frontend/A32/translate/a32_translate.h"
#include "dynarmic/frontend/A64/a64_location_descriptor.h"
#include "dynarmic/frontend/A64/translate/a64_translate.h"
#include "dynarmic/ir/basic_block.h"
#include "dynarmic/ir/opt/passes.h"

using namespace Dynarmic;

static void Optimise(IR::Block& block, bool a64) {
    Optimization::PolyfillPass(block, Optimization::PolyfillOptions{true, true});
    if (a64) {
        Optimization::A64GetSetElimination(block);
    } else {
        Optimization::A32GetSetElimination(block, {});
    }
    Optimization::DeadCodeElimination(block);
    Optimization::ConstantPropagation(block);
    Optimization::DeadCodeElimination(block);
    Optimization::IdentityRemovalPass(block);
    Optimization::VerificationPass(block);
    (void)IR::DumpBlock(block);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 9 + 4) return -1;
    const unsigned mode = data[0] & 3;
    std::uint64_t seed;
    std::memcpy(&seed, data + 1, 8);
    const std::uint8_t* code = data + 9;
    const std::size_t n = size - 9;

    if (mode == 3) {
        const A64::LocationDescriptor loc{0, FP::FPCR{static_cast<std::uint32_t>(seed >> 32)}};
        auto read = [&](std::uint64_t vaddr) -> std::optional<std::uint32_t> {
            if (vaddr + 4 > n) return std::nullopt;
            std::uint32_t v;
            std::memcpy(&v, code + vaddr, 4);
            return v;
        };
        IR::Block block = A64::Translate(loc, read, A64::TranslationOptions{});
        Optimise(block, true);
        return 0;
    }

    for (std::size_t i = 0; i + 4 <= n; i += 4) {
        std::uint32_t insn;
        std::memcpy(&insn, code + i, 4);
        if (mode == 0) {
            const A64::LocationDescriptor loc{i, FP::FPCR{static_cast<std::uint32_t>(seed)}};
            IR::Block block{loc};
            A64::TranslateSingleInstruction(block, loc, insn);
            Optimise(block, true);
        } else {
            const A32::PSR cpsr{static_cast<std::uint32_t>(seed >> 32) & 0xF8000000 | (mode == 2 ? 0x20u : 0u) | 0x10u};
            const A32::LocationDescriptor loc{static_cast<std::uint32_t>(i), cpsr, A32::FPSCR{static_cast<std::uint32_t>(seed)}};
            IR::Block block{loc};
            A32::TranslateSingleInstruction(block, loc, insn);
            Optimise(block, false);
        }
    }
    return 0;
}
