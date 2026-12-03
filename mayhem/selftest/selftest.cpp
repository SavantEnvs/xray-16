// Known-answer self-test of the parsers the fuzz targets exercise (xray-16 ships no test suite).
// Prints one "name value" line per check; mayhem/test.sh diffs it against expected.txt.
#include "stdafx.h"
#include "xrCore/xr_ini.h"
#include "xrCore/XML/XMLDocument.hpp"
#include "xrCore/lzhuf.h"
#include "xrNetServer/NET_Shared.h"
#include "xrNetServer/NET_Compressor.h"
#include "xrMaterialSystem/GameMtlLib.h"
#include "xrSound/Sound.h"
#include "xrSound/SoundRender_Environment.h"
#include "xrCore/PostProcess/PostProcess.hpp"
#include <cstdio>
#include <cstring>
#include <vector>

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    xrDebug::Initialize("");
    Core.Initialize("selftest", "", false);

    // ini: sections, inheritance, typed getters
    const char ini_text[] = "[base]\nspeed = 2.5\nname = \"stalker\"\ncount = 42\n"
                            "[derived]:base\npos = 1, 2.5, -3\nflag = true\n";
    IReader ir((void*)ini_text, sizeof(ini_text) - 1);
    CInifile ini(&ir, "");
    printf("ini.sections %zu\n", ini.sections().size());
    printf("ini.speed %.2f\n", ini.r_float("derived", "speed"));
    printf("ini.name %s\n", ini.r_string_wb("derived", "name").c_str());
    printf("ini.count %d\n", ini.r_s32("base", "count"));
    Fvector3 p = ini.r_fvector3("derived", "pos");
    printf("ini.pos %.1f %.1f %.1f\n", p.x, p.y, p.z);
    printf("ini.flag %d\n", ini.r_bool("derived", "flag") ? 1 : 0);
    printf("ini.has_pos_in_base %d\n", ini.line_exist("base", "pos") ? 1 : 0);

    // xml
    XMLDocument doc;
    const bool ok = doc.Set("<w><background x=\"7\" y=\"1.5\">tex</background><i/><i/><i/></w>", false);
    printf("xml.ok %d\n", ok ? 1 : 0);
    printf("xml.x %d\n", doc.ReadAttribInt("background", 0, "x", -1));
    printf("xml.y %.2f\n", doc.ReadAttribFlt("background", 0, "y", -1.f));
    printf("xml.text %s\n", doc.Read("background", 0, "none"));
    printf("xml.items %zu\n", doc.GetNodesNum(doc.GetRoot(), "i"));

    // chunk container: write two chunks, read them back
    CMemoryWriter w;
    w.open_chunk(3);
    w.w_stringZ("alpha");
    w.close_chunk();
    w.open_chunk(9);
    w.w_u32(0xC0FFEE);
    w.close_chunk();
    IReader cr(w.pointer(), w.size());
    u32 id = 0;
    int n = 0;
    for (IReader* c = cr.open_chunk_iterator(id); c; c = cr.open_chunk_iterator(id, c))
        printf("chunk.%d id=%u len=%zu\n", n++, id, c->length());
    IReader* c9 = cr.open_chunk(9);
    printf("chunk.9 %x\n", c9 ? c9->r_u32() : 0u);
    if (c9)
        c9->close();

    // LZHuf round trip
    const char plain[] = "the zone the zone the zone the zone the zone";
    u8* lz = nullptr;
    size_t lz_sz = 0;
    _compressLZ(&lz, &lz_sz, (void*)plain, sizeof(plain));
    u8* un = nullptr;
    size_t un_sz = 0;
    _decompressLZ(&un, &un_sz, lz, lz_sz);
    printf("lzhuf.size %zu\n", un_sz);
    printf("lzhuf.match %d\n", (un_sz == sizeof(plain) && !memcmp(un, plain, un_sz)) ? 1 : 0);
    xr_free(lz);
    xr_free(un);

    // net packet round trip: NET_Compressor::Compress then Decompress
    NET_Compressor nc;
    std::vector<u8> pk(512, 0), back(512, 0);
    std::vector<u8> msg(200);
    for (size_t k = 0; k < msg.size(); ++k)
        msg[k] = (u8)("xray"[k % 4]);
    const u16 pc = nc.Compress(pk.data(), (u32)pk.size(), msg.data(), (u32)msg.size());
    const u16 pd = nc.Decompress(back.data(), (u32)back.size(), pk.data(), pc);
    printf("net.tag %02x\n", pk[0]);
    printf("net.size %u\n", (unsigned)pd);
    printf("net.match %d\n", (pd == msg.size() && !memcmp(back.data(), msg.data(), pd)) ? 1 : 0);

    // game material: SGameMtl::Load on a hand-written material chunk set (CoP layout)
    {
        CMemoryWriter w;
        w.open_chunk(GAMEMTL_CHUNK_MAIN); w.w_u32(7); w.w_stringZ("materials\\earth"); w.close_chunk();
        w.open_chunk(GAMEMTL_CHUNK_FLAGS); w.w_u32(0x15); w.close_chunk();
        w.open_chunk(GAMEMTL_CHUNK_PHYSICS);
        for (float f : {0.75f, 1.f, 2.f, 3.f, 0.25f}) w.w_float(f);
        w.close_chunk();
        w.open_chunk(GAMEMTL_CHUNK_FACTORS);
        for (float f : {0.5f, 1.f, 1.f, 0.125f}) w.w_float(f);
        w.close_chunk();
        w.open_chunk(GAMEMTL_CHUNK_DENSITY); w.w_float(4.f); w.close_chunk();
        w.open_chunk(GAMEMTL_CHUNK_FACTORS_MP); w.w_float(0.25f); w.close_chunk();
        IReader r(w.pointer(), w.size());
        SGameMtl m;
        const auto v = m.Load(r);
        printf("mtl.version %d\n", (int)v);
        printf("mtl.id %d name %s\n", m.GetID(), m.m_Name.c_str());
        printf("mtl.phys %.2f %.2f %.3f\n", m.fPHFriction, m.fShootFactorMP, m.fSndOcclusionFactor);
    }

    // sound environment: CSoundRender_Environment::load (version 4 record)
    {
        CMemoryWriter w;
        w.w_u32(4); w.w_stringZ("cave");
        for (int k = 0; k < 12; ++k) w.w_float(0.5f * k);
        w.w_u32(9);
        IReader r(w.pointer(), w.size());
        CSoundRender_Environment e;
        const bool ok = e.load(&r);
        printf("senv.load %d %s room=%.1f size=%.1f env=%u\n", ok ? 1 : 0, e.name.c_str(), e.Room, e.EnvironmentSize, e.Environment);
    }

    // post-process value: CEnvelope save/Load_2 round trip and evaluation
    {
        float target = 0.f;
        CPostProcessValue a(&target);
        a.add_value(0.f, 1.f);
        a.add_value(2.f, 3.f);
        CMemoryWriter w;
        a.save(w);
        float target2 = 0.f;
        CPostProcessValue b(&target2);
        IReader r(w.pointer(), w.size());
        b.load(r);
        b.update(2.f);
        printf("pp.keys %zu len=%.1f at2=%.2f\n", b.get_keys_count(), b.get_length(), target2);
    }
    return 0;
}
