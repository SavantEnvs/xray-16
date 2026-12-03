// Multiplayer packet decompression: NET_Compressor::Decompress on a received packet.
#include "fuzz_common.h"
#include "xrNetServer/NET_Shared.h"
#include "xrNetServer/NET_Compressor.h"
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    if (size == 0 || size > 0xFFFF)
        return -1; // packets are bounded by NET_PacketSizeLimit; count is a u32 of a u16-sized buffer
    std::vector<u8> src(data, data + size);
    static u8 out[0x10000];
    return xray_fuzz_run([&] {
        NET_Compressor c;
        const u32 out_size = sizeof(out);
        (void)c.Decompress(out, out_size, src.data(), (u32)src.size());
    });
}
