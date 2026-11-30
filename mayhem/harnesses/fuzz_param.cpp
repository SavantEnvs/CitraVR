// Common::ParamPackage: the "key:value,key:value" parser (with $0/$1/$2 escapes) that reads the
// input-device strings of the user's config file; parse, query, serialize and reparse.
#include <cstdint>
#include <string>
#include "common/param_package.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string in(reinterpret_cast<const char*>(data), size);
    Common::ParamPackage p{in};
    (void)p.Get("engine", std::string{});
    (void)p.Get("port", 0);
    (void)p.Get("deadzone", 0.0f);
    (void)p.Has("code");
    const std::string s = p.Serialize();
    Common::ParamPackage q{s};
    (void)q.Serialize();
    return 0;
}
