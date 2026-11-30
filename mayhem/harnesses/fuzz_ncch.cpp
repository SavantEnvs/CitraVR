// NCCH / NCSD (CCI, CXI) container parser via a temp file: header, ExHeader, ExeFS sections
// (incl. LZSS .code decompression), RomFS reader, program/extdata IDs.
#include <cstdint>
#include <cstdio>
#include <memory>
#include <vector>
#include "core/file_sys/ncch_container.h"
#include "core/file_sys/romfs_reader.h"
#include "core/loader/loader.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string path = FuzzWriteTemp(data, size, ".cxi");
    {
        FileSys::NCCHContainer ncch(path);
        if (ncch.Load() == Loader::ResultStatus::Success) {
            for (const char* name : {".code", "icon", "banner", "logo"}) {
                std::vector<u8> buf;
                (void)ncch.LoadSectionExeFS(name, buf);
            }
            u64_le program_id = 0;
            (void)ncch.ReadProgramId(program_id);
            u64 extdata_id = 0;
            (void)ncch.ReadExtdataId(extdata_id);
            std::shared_ptr<FileSys::RomFSReader> romfs;
            if (ncch.ReadRomFS(romfs, false) == Loader::ResultStatus::Success && romfs) {
                std::vector<u8> buf(0x1000);
                const std::size_t n = std::min<std::size_t>(buf.size(), romfs->GetSize());
                (void)romfs->ReadFile(0, n, buf.data());
            }
        }
    }
    std::remove(path.c_str());
    return 0;
}
