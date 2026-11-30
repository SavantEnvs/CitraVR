// Zstandard / Z3DS decompression of compressed ROM images (common/zstd_compression.cpp).
#include <cstdint>
#include <span>
#include "common/zstd_compression.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::span<const u8> in(data, size);
    (void)Common::Compression::GetDecompressedSize(in);
    (void)Common::Compression::DecompressDataZSTD(in);
    return 0;
}
