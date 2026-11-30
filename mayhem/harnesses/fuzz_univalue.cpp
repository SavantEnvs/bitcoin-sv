// UniValue JSON reader/writer: parses every JSON-RPC / REST body and bitcoin-cli argument.
#include "univalue.h"
#include <cstdint>
#include <cstddef>
#include <string>

static void walk(const UniValue& v, int depth)
{
    if(depth > 64) return;
    try
    {
        switch(v.getType())
        {
        case UniValue::VNUM:
            (void)v.get_real();
            (void)v.get_int64();
            break;
        case UniValue::VOBJ:
            for(const auto& k : v.getKeys()) (void)v[k];
            [[fallthrough]];
        case UniValue::VARR:
            for(const auto& c : v.getValues()) walk(c, depth + 1);
            break;
        default:
            break;
        }
    }
    catch(const std::exception&)
    {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const std::string s(reinterpret_cast<const char*>(data), size);
    UniValue v;
    if(!v.read(s)) return 0;
    const std::string w = v.write();
    (void)v.write(2, 4);
    walk(v, 0);
    UniValue v2;
    if(!v2.read(w)) __builtin_trap();   // writer output must re-parse
    if(v2.write() != w) __builtin_trap();
    return 0;
}
