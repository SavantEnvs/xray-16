// Game archive (.db / .xdb resource packs, the main way mods ship data): what
// CLocatorAPI::ProcessArchive does for every archive the file system finds — read the optional
// header chunk (CFS_HeaderChunkID) as an ini file, then CLocatorAPI::LoadArchive, which reads
// the (LZHuf-compressed, for ShoC .db also XOR-"encrypted") file table chunk and registers each
// entry. ProcessArchive is private, so the harness performs its three steps through the same
// engine functions (open_chunk(fd, ...), CInifile(IReader*), LoadArchive). Archives are files the
// engine opens by path, so the input is written to a scratch file first; byte 0 picks the
// extension (.xdb, or .db which LoadArchive treats as an encrypted ShoC archive when it has no
// header). Each input gets a fresh CLocatorAPI, so no registered file survives into the next.
#include "fuzz_common.h"
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

// xrCore/LocatorAPI.cpp (file scope, not in a header)
IReader* open_chunk(int fd, u32 ID, pcstr archiveName, size_t archiveSize, bool shouldDecrypt);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    if (size < 1)
        return -1;
    const bool xdb = data[0] & 1;
    const char* tmp = getenv("TMPDIR");
    std::string path = std::string(tmp && *tmp ? tmp : "/tmp") + "/xray_fuzz_archive_XXXXXX" + (xdb ? ".xdb" : ".db");
    const int fd = mkstemps(&path[0], xdb ? 4 : 3);
    if (fd < 0)
        return 0;
    const bool written = write(fd, data + 1, size - 1) == ssize_t(size - 1);
    close(fd);
    if (written && size > 1) // archive::open asserts a non-empty file
    {
        // A failed engine check unwinds out of LoadArchive; the guard still closes the file and
        // frees the header so nothing leaks into the next input.
        struct ArchiveGuard
        {
            CLocatorAPI::archive A;
            ~ArchiveGuard()
            {
                if (A.hSrcFile > 0)
                    A.close();
                xr_delete(A.header);
            }
        };
        xray_fuzz_run([&] {
            CLocatorAPI loc;
            ArchiveGuard g;
            CLocatorAPI::archive& A = g.A;
            A.vfs_idx = 0;
            A.path = path.c_str();
            A.open();
            if (IReader* hdr = open_chunk(A.hSrcFile, CFS_HeaderChunkID, A.path.c_str(), A.size, false))
            {
                A.header = xr_new<CInifile>(hdr, "archive_header");
                hdr->close();
                (void)A.header->r_bool("header", "auto_load");
            }
            // ProcessArchive loads it when auto_load is set or with -auto_load_arch; always load.
            loc.LoadArchive(A);
        });
    }
    unlink(path.c_str());
    return 0;
}
