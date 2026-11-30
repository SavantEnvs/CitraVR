// Gateway cheat file parser (user-supplied cheats/<titleid>.txt) via a temp file.
#include <cstdint>
#include <cstdio>
#include "core/cheats/gateway_cheat.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string path = FuzzWriteTemp(data, size, ".txt");
    {
        auto cheats = Cheats::GatewayCheat::LoadFile(path);
        for (const auto& c : cheats) {
            (void)c->ToString();
            (void)c->GetCode();
            (void)c->GetComments();
            (void)c->GetName();
        }
    }
    std::remove(path.c_str());
    return 0;
}
