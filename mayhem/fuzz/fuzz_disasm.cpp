// A32 ARM and Thumb disassemblers: each 4-byte (ARM) / 2-byte (Thumb) unit of the input is decoded.
#include <cstdint>
#include <cstring>
#include <string>

#include "dynarmic/frontend/A32/disassembler/disassembler.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return -1;
    std::size_t sink = 0;
    for (std::size_t i = 0; i + 4 <= size; i += 4) {
        std::uint32_t w;
        std::memcpy(&w, data + i, 4);
        sink += Dynarmic::A32::DisassembleArm(w).size();
    }
    for (std::size_t i = 0; i + 2 <= size; i += 2) {
        std::uint16_t h;
        std::memcpy(&h, data + i, 2);
        sink += Dynarmic::A32::DisassembleThumb16(h).size();
    }
    return sink == 0xFFFFFFFFFFFF ? 1 : 0;
}
