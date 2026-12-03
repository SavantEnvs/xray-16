// PPMd decompression of received data: ppmd_decompress (NET_Compressor's DECODE, multiplayer
// packets) and ppmd_decompress_mt (game_cl_mp: screenshots / config files sent by other players),
// both on untrusted bytes. ppmd_initialize() runs once at start-up: ppmd_decompress takes
// PPMD_Lock before calling it, and the game always compresses (which initialises) first.
#include "fuzz_common.h"
#include "xrCore/Compression/ppmd_compressor.h"
#include <vector>

void ppmd_initialize(); // xrCore/Compression/ppmd_compressor.cpp (not in the header)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static bool ppmd_ready = (xray_fuzz_init(), ppmd_initialize(), true);
    (void)ppmd_ready;
    if (size < 1)
        return -1;
    const bool mt = data[0] & 1;
    std::vector<u8> src(data + 1, data + size);
    // Destination: game_cl_mp decompresses into a buffer sized by the sender's announced size;
    // a fixed 64 KiB heap buffer stands in for it (ASan sees any write past its end).
    std::vector<u8> dest(0x10000);
    return xray_fuzz_run([&] {
        const u32 dsz = (u32)dest.size();
        const u32 ssz = (u32)src.size();
        if (mt)
            (void)ppmd_decompress_mt(dest.data(), dsz, src.data(), ssz, ppmd_yield_callback_t());
        else
            (void)ppmd_decompress(dest.data(), dsz, src.data(), ssz);
    });
}
