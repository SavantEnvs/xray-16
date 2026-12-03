// Sound environment library (sEnvironment.xr, EAX/reverb presets; shipped and replaced by mods):
// the loop of SoundEnvironment_LIB::Load — open_chunk(0..n) and CSoundRender_Environment::load
// on each chunk. Load(name) only differs in opening the file through FS.r_open (needs an
// initialised file system), so the harness runs the same loop on the input bytes.
#include "fuzz_common.h"
#include "xrSound/Sound.h"
#include "xrSound/SoundRender_Environment.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        IReader F(s.data(), s.size());
        IReader* C;
        for (u32 chunk = 0; nullptr != (C = F.open_chunk(chunk)); chunk++)
        {
            CSoundRender_Environment E;
            if (E.load(C))
                E.clamp();
            C->close();
        }
    });
}
