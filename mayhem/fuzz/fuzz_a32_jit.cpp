// A32 frontend + IR + x64 backend. FUZZ_THUMB selects Thumb (16-bit units) or ARM mode.
// Layout: [0..7] register seed, [8..11] FPSCR, [12..15] CPSR flag bits, [16..] code.
#include "guest_env.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 20) return -1;  // header + at least one instruction
    std::uint64_t seed;
    std::uint32_t fpscr, flags;
    std::memcpy(&seed, data, 8);
    std::memcpy(&fpscr, data + 8, 4);
    std::memcpy(&flags, data + 12, 4);
    std::size_t n = size - 16;
    if (n > fuzzenv::kMaxCodeBytes) n = fuzzenv::kMaxCodeBytes;

#ifdef FUZZ_THUMB
    constexpr bool thumb = true;
#else
    constexpr bool thumb = false;
#endif
    fuzzenv::A32Env env(thumb, data + 16, n);
    Dynarmic::A32::UserConfig config;
    config.callbacks = &env;
    Dynarmic::A32::Jit jit{config};
    env.jit = &jit;

    fuzzenv::Rng rng(seed);
    for (std::size_t i = 0; i < 15; i++) jit.Regs()[i] = static_cast<std::uint32_t>(rng.Next());
    jit.Regs()[15] = 0;
    for (auto& r : jit.ExtRegs()) r = static_cast<std::uint32_t>(rng.Next());
    jit.SetFpscr(fpscr);
    // User mode (0x10) plus the NZCVQ flag bits; T (0x20) for Thumb. IT state and GE stay clear.
    jit.SetCpsr(0x10 | (thumb ? 0x20 : 0) | (flags & 0xF8000000));
    jit.Run();
    return 0;
}
