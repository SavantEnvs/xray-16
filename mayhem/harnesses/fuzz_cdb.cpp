// Collision-model cache (the level CFORM cache written by CDB::MODEL::serialize): the OPCODE
// AABB tree reader CDB::MODEL::deserialize_tree(IReader*) -> OPCODE_Model::Load, which rebuilds
// the node pointers from the file's offsets. MODEL::deserialize(path) opens the file through
// FS.r_open (needs an initialised file system), then performs the same tree->Load after the
// vertex/triangle arrays; deserialize_tree is the engine's own IReader entry to that reader.
#include "fuzz_common.h"
#include "xrCDB/xrCDB.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        IReader r(s.data(), s.size());
        CDB::MODEL m;
        m.deserialize_tree(&r);
    });
}
