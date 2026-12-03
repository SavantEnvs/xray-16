// Post-process effector animation (.ppe, game_anims / level folders): the body of
// BasicPostProcessAnimator::Load (PostProcess.cpp) — version, 10/11 CPostProcessColor /
// CPostProcessValue::load -> CEnvelope::Load_2, the cm_tex1 string — then Process() over the
// loaded animation. Load(name) itself only differs in opening the file through FS.r_open
// (needs an initialised file system), so the harness runs the same reads on the input bytes.
#include "fuzz_common.h"
#include "xrCore/PostProcess/PostProcess.hpp"

namespace
{
class FuzzPPAnimator final : public BasicPostProcessAnimator
{
public:
    void LoadFrom(IReader& F)
    {
        const u32 dwVersion = F.r_u32();
        for (int i = 0; i < 10; ++i)
            m_Params[i]->load(F);
        if (dwVersion >= 0x0002)
        {
            m_Params[10]->load(F);
            F.r_stringZ(m_EffectorParams.cm_tex1);
        }
        f_length = GetLength();
    }
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    // Every .ppe starts with the fixed part Load reads unconditionally: the u32 version, three
    // CPostProcessColor (f32 base + three envelopes) and seven CPostProcessValue (one envelope),
    // where the smallest envelope is 4 bytes (two behaviour u8 + a u16 key count of 0):
    // 4 + 3 * (4 + 3 * 4) + 7 * 4 = 80 bytes. Shorter data is not a post-process file.
    if (size < 80)
        return -1;
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        IReader r(s.data(), s.size());
        FuzzPPAnimator a;
        a.LoadFrom(r);
        SPPInfo info;
        for (float t = 0.f; t < 3.f; t += 0.5f)
            a.Process(t, info);
    });
}
