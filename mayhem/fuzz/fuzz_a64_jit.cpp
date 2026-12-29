// A64 frontend + IR + x64 backend: the input is guest A64 code run for a bounded number of ticks.
// Layout: [0..7] register/vector seed, [8..11] FPCR, [12..15] PSTATE bits, [16..] code (4-byte words).
#include "guest_env.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 20) return -1;  // header + at least one instruction word
    std::uint64_t seed;
    std::uint32_t fpcr, pstate;
    std::memcpy(&seed, data, 8);
    std::memcpy(&fpcr, data + 8, 4);
    std::memcpy(&pstate, data + 12, 4);
    std::size_t n = size - 16;
    if (n > fuzzenv::kMaxCodeBytes) n = fuzzenv::kMaxCodeBytes;

    fuzzenv::A64Env env(data + 16, n);
    Dynarmic::A64::Jit jit{Dynarmic::A64::UserConfig{&env}};
    env.jit = &jit;

    fuzzenv::Rng rng(seed);
    for (std::size_t i = 0; i < 31; i++) jit.SetRegister(i, rng.Next());
    for (std::size_t i = 0; i < 32; i++) jit.SetVector(i, {rng.Next(), rng.Next()});
    jit.SetSP(rng.Next() & ~std::uint64_t{0xF});
    jit.SetFpcr(fpcr);
    jit.SetPstate(pstate & 0xF0000000);
    jit.SetPC(0);
    jit.Run();
    return 0;
}
