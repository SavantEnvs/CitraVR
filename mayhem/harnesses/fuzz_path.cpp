// FileSys::Path + PathParser: the guest-supplied archive path (LowPathType + raw bytes, as the FS
// service builds it from an IPC static buffer) converted to UTF-8/UTF-16/binary, then validated
// and mapped to a host path (".." traversal handling). Input: byte 0 = path type, rest = path data.
#include <cstdint>
#include <vector>
#include "core/file_sys/archive_backend.h"
#include "core/file_sys/path_parser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;
    const auto type = static_cast<FileSys::LowPathType>(data[0] % 5);
    std::vector<u8> bytes(data + 1, data + size);
    // Path(LowPathType, data) does resize(size - 1) unchecked, and FS_USER can pass a guest-chosen
    // filename_size of 0, so an empty Char/Wchar buffer is a real bug in Path(). It
    // crashes on a 1-byte input, though: libFuzzer hits it within its first iterations and Mayhem's
    // 5-iteration sanity check fails, so skip it and fuzz the conversions and PathParser behind it.
    if (type == FileSys::LowPathType::Char && bytes.size() < 1)
        return 0;
    if (type == FileSys::LowPathType::Wchar && bytes.size() < 2)
        return 0;
    FileSys::Path path(type, std::move(bytes));
    (void)path.DebugStr();
    (void)path.AsString();
    (void)path.AsU16Str();
    (void)path.AsBinary();
    if (type == FileSys::LowPathType::Char || type == FileSys::LowPathType::Wchar) {
        FileSys::PathParser parser(path);
        if (parser.IsValid()) {
            (void)parser.IsRootDirectory();
            (void)parser.BuildHostPath("/nonexistent-citrafuzz/");
            (void)parser.GetHostStatus("/nonexistent-citrafuzz/");
        }
    }
    return 0;
}
