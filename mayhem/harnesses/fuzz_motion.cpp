// Animation loaders: object motion (.anm, COMotion), skeletal motion (.skl, CSMotion) and clips
// (CClip), through CCustomMotion::Load -> CEnvelope::Load_1/Load_2, then evaluation.
#include "fuzz_common.h"
#include "xrCore/Animation/Motion.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    if (size < 1)
        return -1;
    const u8 sel = data[0] % 3;
    std::string s(reinterpret_cast<const char*>(data) + 1, size - 1);
    return xray_fuzz_run([&] {
        IReader r(s.data(), s.size());
        if (sel == 0)
        {
            COMotion m;
            if (m.Load(r) && m.FPS() > 0.f)
            {
                Fvector t, rot;
                for (int f = m.FrameStart(); f <= m.FrameStart() + 4; ++f)
                    m._Evaluate(f / m.FPS(), t, rot);
            }
        }
        else if (sel == 1)
        {
            CSMotion m;
            if (m.Load(r) && m.FPS() > 0.f)
            {
                Fvector t, rot;
                for (int b = 0; b < (int)m.BoneMotions().size(); ++b)
                    m._Evaluate(b, m.FrameStart() / m.FPS(), t, rot);
            }
        }
        else
        {
            CClip c;
            (void)c.Load(r);
        }
    });
}
