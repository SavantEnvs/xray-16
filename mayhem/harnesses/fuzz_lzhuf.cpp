// LZHuf decompressor (_decompressLZ) used for compressed chunks and saved games.
#include "fuzz_common.h"
#include "xrCore/lzhuf.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    // An LZHuf stream always starts with the 4-byte little-endian uncompressed size that
    // _compressLZ writes (LzHuf.cpp Encode/Decode); shorter data is not a stream. A header of
    // 0xFFFFFFFF still reaches Decode()'s size handling.
    if (size < 4)
        return -1;
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        u8* out = nullptr;
        size_t out_sz = 0;
        // Real callers pass the expected uncompressed size as total_size (the archive reader passes
        // the file-table size); Decode() rejects a header that claims more. 1 MiB bounds it here.
        _decompressLZ(&out, &out_sz, s.data(), s.size(), 1 << 20);
        xr_free(out);
    });
}
