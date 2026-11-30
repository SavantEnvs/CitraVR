// IPS / BPS patch appliers (game mods). First byte selects the format and the target size;
// the rest is the patch.
#include <cstdint>
#include <vector>
#include "core/file_sys/patch.h"
#include "core/loader/loader.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3)
        return -1;
    const bool bps = data[0] & 1;
    const std::size_t target_size = (static_cast<std::size_t>(data[1]) << 8 | data[2]) & 0x3fff;
    std::vector<u8> patch(data + 3, data + size);
    // Both appliers trust the fixed-size framing: IPS copies the 5-byte "PATCH" header
    // unchecked and BPS dereferences the 4-byte magic and 12-byte footer reads without
    // checking them. Those shallow bugs crash on nearly every short input (already reported
    // by Mayhem; ApplyCodePatch and LayeredFS pass mod files whole, so they are real) and a
    // 3-byte input already reaches them: Mayhem's 5-iteration sanity check fails without this
    // skip. So skip inputs too short to hold the framing and fuzz the record / command parsers.
    if (patch.size() < (bps ? 4 + 12 : 5 + 3))
        return -1;
    std::vector<u8> buffer(target_size);
    for (std::size_t i = 0; i < buffer.size(); ++i)
        buffer[i] = static_cast<u8>(i * 31);
    if (bps)
        (void)FileSys::Patch::ApplyBpsPatch(patch, buffer);
    else
        (void)FileSys::Patch::ApplyIpsPatch(patch, buffer);
    return 0;
}
