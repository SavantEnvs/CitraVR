// Shared helpers for the CitraVR fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once
#include <cstdint>
#include <cstdlib>
#include <string>
#include <unistd.h>

// Writes the input to a fresh temp file under $TMPDIR (default /tmp) with the given suffix and
// returns its path; the caller unlinks it. Citra's loaders and cheat parser take file paths.
inline std::string FuzzWriteTemp(const uint8_t* data, size_t size, const char* suffix) {
    const char* dir = std::getenv("TMPDIR");
    std::string path = std::string(dir && *dir ? dir : "/tmp") + "/citrafuzzXXXXXX" + suffix;
    int fd = mkstemps(path.data(), static_cast<int>(std::char_traits<char>::length(suffix)));
    if (fd < 0)
        std::abort();
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0)
            std::abort();
        off += static_cast<size_t>(n);
    }
    close(fd);
    return path;
}
