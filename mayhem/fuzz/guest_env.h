// Shared guest-environment helpers for the JIT harnesses.
#pragma once
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <vector>

#include "dynarmic/interface/A32/a32.h"
#include "dynarmic/interface/A64/a64.h"

namespace fuzzenv {

// Ticks the guest may run. Bounded so that every input terminates; Jit::Run returns when the
// callbacks report no ticks remaining (the same mechanism dynarmic's own tests use).
constexpr std::uint64_t kTicks = 2000;
constexpr std::size_t kMaxCodeBytes = 4096;

struct Rng {
    std::uint64_t s;
    explicit Rng(std::uint64_t seed) : s(seed | 1) {}
    std::uint64_t Next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
};

class A32Env final : public Dynarmic::A32::UserCallbacks {
public:
    A32Env(bool thumb_, const std::uint8_t* code, std::size_t n) : thumb(thumb_) {
        code_mem.assign(code, code + n);
        // Pad with an infinite loop (B . / B .), like dynarmic's ArmTestEnv/ThumbTestEnv.
        const std::uint8_t pad[4] = {0xFE, 0xFF, 0xFF, 0xEA};
        const std::uint8_t tpad[4] = {0xFE, 0xE7, 0xFE, 0xE7};
        while (code_mem.size() % 4 != 0) code_mem.push_back(0);
        for (int i = 0; i < 4; i++) code_mem.push_back(thumb ? tpad[i] : pad[i]);
    }
    Dynarmic::A32::Jit* jit = nullptr;
    bool thumb;
    std::uint64_t ticks_left = kTicks;
    std::vector<std::uint8_t> code_mem;
    std::map<std::uint32_t, std::uint8_t> mem;

    std::optional<std::uint32_t> MemoryReadCode(std::uint32_t vaddr) override {
        if (vaddr <= code_mem.size() && code_mem.size() - vaddr >= 4) {  // overflow-safe: vaddr + 4 wraps
            std::uint32_t v;
            std::memcpy(&v, &code_mem[vaddr], 4);
            return v;
        }
        std::uint32_t v;
        const char* p = thumb ? "\xFE\xE7\xFE\xE7" : "\xFE\xFF\xFF\xEA";
        std::memcpy(&v, p, 4);
        return v;
    }
    std::uint8_t MemoryRead8(std::uint32_t vaddr) override {
        if (vaddr < code_mem.size()) return code_mem[vaddr];
        if (auto it = mem.find(vaddr); it != mem.end()) return it->second;
        return static_cast<std::uint8_t>(vaddr);
    }
    std::uint16_t MemoryRead16(std::uint32_t a) override { return MemoryRead8(a) | MemoryRead8(a + 1) << 8; }
    std::uint32_t MemoryRead32(std::uint32_t a) override { return MemoryRead16(a) | std::uint32_t(MemoryRead16(a + 2)) << 16; }
    std::uint64_t MemoryRead64(std::uint32_t a) override { return MemoryRead32(a) | std::uint64_t(MemoryRead32(a + 4)) << 32; }
    void MemoryWrite8(std::uint32_t a, std::uint8_t v) override {
        if (a < code_mem.size()) {
            code_mem[a] = v;
            jit->ClearCache();
            return;
        }
        mem[a] = v;
    }
    void MemoryWrite16(std::uint32_t a, std::uint16_t v) override { MemoryWrite8(a, v); MemoryWrite8(a + 1, v >> 8); }
    void MemoryWrite32(std::uint32_t a, std::uint32_t v) override { MemoryWrite16(a, v); MemoryWrite16(a + 2, v >> 16); }
    void MemoryWrite64(std::uint32_t a, std::uint64_t v) override { MemoryWrite32(a, v); MemoryWrite32(a + 4, v >> 32); }
    // The JIT is a single guest thread here, so the exclusive store always succeeds.
    bool MemoryWriteExclusive8(std::uint32_t a, std::uint8_t v, std::uint8_t) override { MemoryWrite8(a, v); return true; }
    bool MemoryWriteExclusive16(std::uint32_t a, std::uint16_t v, std::uint16_t) override { MemoryWrite16(a, v); return true; }
    bool MemoryWriteExclusive32(std::uint32_t a, std::uint32_t v, std::uint32_t) override { MemoryWrite32(a, v); return true; }
    bool MemoryWriteExclusive64(std::uint32_t a, std::uint64_t v, std::uint64_t) override { MemoryWrite64(a, v); return true; }

    // A host that has no interpreter or OS to hand these to stops the guest.
    void InterpreterFallback(std::uint32_t, std::size_t) override { jit->HaltExecution(); }
    void CallSVC(std::uint32_t) override { jit->HaltExecution(); }
    void ExceptionRaised(std::uint32_t, Dynarmic::A32::Exception) override { jit->HaltExecution(); }
    void AddTicks(std::uint64_t t) override { ticks_left = t > ticks_left ? 0 : ticks_left - t; }
    std::uint64_t GetTicksRemaining() override { return ticks_left; }
};

class A64Env final : public Dynarmic::A64::UserCallbacks {
public:
    using Vector = Dynarmic::A64::Vector;
    A64Env(const std::uint8_t* code, std::size_t n) {
        code_mem.assign(code, code + n);
        while (code_mem.size() % 4 != 0) code_mem.push_back(0);
        const std::uint8_t b[4] = {0x00, 0x00, 0x00, 0x14};  // B .
        for (int i = 0; i < 4; i++) code_mem.push_back(b[i]);
    }
    Dynarmic::A64::Jit* jit = nullptr;
    std::uint64_t ticks_left = kTicks;
    std::vector<std::uint8_t> code_mem;
    std::map<std::uint64_t, std::uint8_t> mem;

    bool InCode(std::uint64_t a) const { return a < code_mem.size(); }
    std::optional<std::uint32_t> MemoryReadCode(std::uint64_t vaddr) override {
        if (vaddr <= code_mem.size() && code_mem.size() - vaddr >= 4) {  // overflow-safe: vaddr + 4 wraps
            std::uint32_t v;
            std::memcpy(&v, &code_mem[vaddr], 4);
            return v;
        }
        return 0x14000000;  // B .
    }
    std::uint8_t MemoryRead8(std::uint64_t a) override {
        if (InCode(a)) return code_mem[a];
        if (auto it = mem.find(a); it != mem.end()) return it->second;
        return static_cast<std::uint8_t>(a);
    }
    std::uint16_t MemoryRead16(std::uint64_t a) override { return MemoryRead8(a) | MemoryRead8(a + 1) << 8; }
    std::uint32_t MemoryRead32(std::uint64_t a) override { return MemoryRead16(a) | std::uint32_t(MemoryRead16(a + 2)) << 16; }
    std::uint64_t MemoryRead64(std::uint64_t a) override { return MemoryRead32(a) | std::uint64_t(MemoryRead32(a + 4)) << 32; }
    Vector MemoryRead128(std::uint64_t a) override { return {MemoryRead64(a), MemoryRead64(a + 8)}; }
    void MemoryWrite8(std::uint64_t a, std::uint8_t v) override {
        if (InCode(a)) {
            code_mem[a] = v;
            jit->ClearCache();
            return;
        }
        mem[a] = v;
    }
    void MemoryWrite16(std::uint64_t a, std::uint16_t v) override { MemoryWrite8(a, v); MemoryWrite8(a + 1, v >> 8); }
    void MemoryWrite32(std::uint64_t a, std::uint32_t v) override { MemoryWrite16(a, v); MemoryWrite16(a + 2, v >> 16); }
    void MemoryWrite64(std::uint64_t a, std::uint64_t v) override { MemoryWrite32(a, v); MemoryWrite32(a + 4, v >> 32); }
    void MemoryWrite128(std::uint64_t a, Vector v) override { MemoryWrite64(a, v[0]); MemoryWrite64(a + 8, v[1]); }
    bool MemoryWriteExclusive8(std::uint64_t a, std::uint8_t v, std::uint8_t) override { MemoryWrite8(a, v); return true; }
    bool MemoryWriteExclusive16(std::uint64_t a, std::uint16_t v, std::uint16_t) override { MemoryWrite16(a, v); return true; }
    bool MemoryWriteExclusive32(std::uint64_t a, std::uint32_t v, std::uint32_t) override { MemoryWrite32(a, v); return true; }
    bool MemoryWriteExclusive64(std::uint64_t a, std::uint64_t v, std::uint64_t) override { MemoryWrite64(a, v); return true; }
    bool MemoryWriteExclusive128(std::uint64_t a, Vector v, Vector) override { MemoryWrite128(a, v); return true; }

    void InterpreterFallback(std::uint64_t, std::size_t) override { jit->HaltExecution(); }
    void CallSVC(std::uint32_t) override { jit->HaltExecution(); }
    void ExceptionRaised(std::uint64_t, Dynarmic::A64::Exception) override { jit->HaltExecution(); }
    void AddTicks(std::uint64_t t) override { ticks_left = t > ticks_left ? 0 : ticks_left - t; }
    std::uint64_t GetTicksRemaining() override { return ticks_left; }
    std::uint64_t GetCNTPCT() override { return 0x10000000000 - ticks_left; }
};

}  // namespace fuzzenv
