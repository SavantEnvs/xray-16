// LTX/ini config parser: CInifile(IReader*) -> CInifile::Load, then the typed getters game code
// uses on every item, and save_as (serialisation back to text).
#include "fuzz_common.h"
#include "xrCore/xr_ini.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        IReader r(s.data(), s.size());
        CInifile ini(&r, "");
        for (const auto& sec : ini.sections())
        {
            for (const auto& it : sec->Data)
            {
                pcstr S = sec->Name.c_str();
                pcstr L = it.first.c_str();
                if (!L || !it.second.size())
                    continue;
                (void)ini.r_string(S, L);
                (void)ini.r_string_wb(S, L);
                (void)ini.r_float(S, L);
                (void)ini.r_s32(S, L);
                (void)ini.r_bool(S, L);
                (void)ini.r_fvector3(S, L);
                (void)ini.r_fvector4(S, L);
                (void)ini.r_fcolor(S, L);
            }
        }
        CMemoryWriter w;
        ini.save_as(w);
    });
}
