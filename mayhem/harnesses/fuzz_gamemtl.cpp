// Game material library (gamemtl.xr, shipped and replaced by mods): the per-material loader
// SGameMtl::Load(IReader&) on every material chunk of the library's GAMEMTLS_CHUNK_MTLS block.
// CGameMtlLibrary::Load() itself only opens the file through FS.r_open (which needs an
// initialised file system and a game-data root); the harness repeats its chunk walk
// (GameMtlLib.cpp: version + autoinc chunks, then open_chunk_iterator over the materials) on the
// input bytes. Material *pairs* (SGameMtlPair::Load) are not loaded: they create sounds and
// wallmarks through GEnv.Sound / the render factory, which only exist with a sound device and a
// renderer.
#include "fuzz_common.h"
#include "xrMaterialSystem/GameMtlLib.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        IReader fs(s.data(), s.size());
        if (!fs.find_chunk(GAMEMTLS_CHUNK_VERSION))
            return;
        if (static_cast<EGameMtlVersion>(fs.r_u16()) != GAMEMTL_VERSION_COP)
            return; // CGameMtlLibrary::Load rejects other versions the same way
        if (!fs.find_chunk(GAMEMTLS_CHUNK_AUTOINC))
            return;
        (void)fs.r_u32();
        (void)fs.r_u32();
        if (IReader* OBJ = fs.open_chunk(GAMEMTLS_CHUNK_MTLS))
        {
            u32 count;
            for (IReader* O = OBJ->open_chunk_iterator(count); O; O = OBJ->open_chunk_iterator(count, O))
            {
                SGameMtl m;
                (void)m.Load(*O);
            }
            OBJ->close();
        }
    });
}
