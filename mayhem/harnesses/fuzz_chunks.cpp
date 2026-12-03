// Chunked binary container reader every X-Ray asset uses (IReader::open_chunk_iterator /
// open_chunk / find_chunk, including the LZHuf-compressed chunk path), plus the string readers.
#include "fuzz_common.h"

static void walk(IReader* r, int depth)
{
    u32 id = 0;
    for (IReader* c = r->open_chunk_iterator(id); c; c = r->open_chunk_iterator(id, c))
    {
        if (depth < 3)
            walk(c, depth + 1);
        else if (!c->eof())
        {
            xr_string s;
            c->r_stringZ(s);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    if (size < 4)
        return -1;
    // First 4 bytes: a chunk id to look up directly; the rest is the container.
    u32 want;
    memcpy(&want, data, 4);
    std::string s(reinterpret_cast<const char*>(data) + 4, size - 4);
    return xray_fuzz_run([&] {
        IReader r(s.data(), s.size());
        walk(&r, 0);
        r.rewind();
        if (IReader* c = r.open_chunk(want))
        {
            while (!c->eof())
            {
                shared_str str;
                c->r_stringZ(str);
            }
            c->close();
        }
    });
}
