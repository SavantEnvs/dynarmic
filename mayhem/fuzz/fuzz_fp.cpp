// Soft-float helpers (src/dynarmic/common/fp/op): operands, FPCR and rounding mode come from the input.
// Layout: [0] op selector, [1] width selector, [2] rounding mode, [3] ibits, [4] fbits, [5] flags,
//         [6..9] FPCR, [10..33] three u64 operands.
#include <cstdint>
#include <cstring>

#include "dynarmic/common/fp/fpcr.h"
#include "dynarmic/common/fp/fpsr.h"
#include "dynarmic/common/fp/op.h"
#include "dynarmic/common/fp/op/FPNeg.h"
#include "dynarmic/common/fp/rounding_mode.h"

using namespace Dynarmic;

template<typename T>
static std::uint64_t Run(unsigned op, std::uint64_t a, std::uint64_t b, std::uint64_t c, FP::FPCR fpcr, FP::RoundingMode rm,
                         size_t ibits, size_t fbits, bool flag, FP::FPSR& fpsr) {
    const T x = static_cast<T>(a), y = static_cast<T>(b), z = static_cast<T>(c);
    switch (op % 12) {
    case 0: return FP::FPMulAdd<T>(x, y, z, fpcr, fpsr);
    case 1: return FP::FPMulSub<T>(x, y, z, fpcr, fpsr);
    case 2: return FP::FPRecipEstimate<T>(x, fpcr, fpsr);
    case 3: return FP::FPRecipExponent<T>(x, fpcr, fpsr);
    case 4: return FP::FPRecipStepFused<T>(x, y, fpcr, fpsr);
    case 5: return FP::FPRSqrtEstimate<T>(x, fpcr, fpsr);
    case 6: return FP::FPRSqrtStepFused<T>(x, y, fpcr, fpsr);
    case 7: return FP::FPCompareEQ<T>(x, y, fpcr, fpsr);
    case 8: return FP::FPToFixed<T>(ibits, x, fbits, flag, fpcr, rm, fpsr);
    case 9: return FP::FPRoundInt<T>(x, fpcr, rm, flag, fpsr);
    case 10: return FP::FPNeg<T>(x);
    default: return FP::FPMulAdd<T>(z, x, y, fpcr, fpsr);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 34) return -1;
    const unsigned op = data[0], width = data[1] % 5;
    // RoundingMode has 6 enumerators (rounding_mode.h, ToOdd = 5) and FPToFixed/FPRoundInt ASSERT it is not ToOdd.
    if (data[2] >= 5) return -1;
    const auto rm = static_cast<FP::RoundingMode>(data[2]);
    // FPToFixed's contract (op/FPToFixed.cpp): ibits <= 64 and fbits <= ibits.
    const size_t ibits = data[3], fbits = data[4];
    if (op % 12 == 8 && (ibits > 64 || fbits > ibits)) return -1;
    const bool flag = data[5] & 1;
    std::uint32_t fpcr_raw;
    std::uint64_t a, b, c;
    std::memcpy(&fpcr_raw, data + 6, 4);
    std::memcpy(&a, data + 10, 8);
    std::memcpy(&b, data + 18, 8);
    std::memcpy(&c, data + 26, 8);
    const FP::FPCR fpcr{fpcr_raw};
    FP::FPSR fpsr;
    std::uint64_t r = 0;
    switch (width) {
    case 0: r = Run<std::uint16_t>(op, a, b, c, fpcr, rm, ibits, fbits, flag, fpsr); break;
    case 1: r = Run<std::uint32_t>(op, a, b, c, fpcr, rm, ibits, fbits, flag, fpsr); break;
    case 2: r = Run<std::uint64_t>(op, a, b, c, fpcr, rm, ibits, fbits, flag, fpsr); break;
    case 3: // conversions between widths
        r = FP::FPConvert<std::uint32_t, std::uint16_t>(static_cast<std::uint16_t>(a), fpcr, rm, fpsr) ^
            FP::FPConvert<std::uint64_t, std::uint32_t>(static_cast<std::uint32_t>(b), fpcr, rm, fpsr) ^
            FP::FPConvert<std::uint64_t, std::uint16_t>(static_cast<std::uint16_t>(c), fpcr, rm, fpsr);
        break;
    default:
        r = FP::FPConvert<std::uint16_t, std::uint32_t>(static_cast<std::uint32_t>(a), fpcr, rm, fpsr) ^
            FP::FPConvert<std::uint16_t, std::uint64_t>(b, fpcr, rm, fpsr) ^
            FP::FPConvert<std::uint32_t, std::uint64_t>(c, fpcr, rm, fpsr);
        break;
    }
    return r == 0x123456789abcdef1ull ? 1 : 0;
}
