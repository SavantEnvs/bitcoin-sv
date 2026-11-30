// miner-info JSON document parsing / validation (ParseMinerInfoDoc, ParseDataRefs,
// VerifyDataObject) -- the JSON carried in miner-info coinbase outputs.
#include "fuzz_init.h"
#include "miner_id/miner_info.h"
#include "miner_id/miner_info_doc.h"
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    // UniValue::read(const char*, size_t) (src/univalue/lib/univalue_read.cpp getJsonToken) reads
    // one byte past `size` when the buffer is not NUL-terminated, so a raw libFuzzer buffer
    // aborts every run. Parse a NUL-terminated copy; the coinbase path (fuzz_block) still
    // feeds the unterminated script bytes.
    const std::string copy(reinterpret_cast<const char*>(data), size);
    const std::string_view sv(copy);
    try
    {
        auto r = ParseMinerInfoDoc(sv);
        if(const auto* doc = std::get_if<miner_info_doc>(&r))
            (void)to_json(*doc);
    }
    catch(const std::exception&)
    {
    }
    try
    {
        (void)ParseDataRefs(sv);
    }
    catch(const std::exception&)
    {
    }
    try
    {
        (void)VerifyDataObject(sv);
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
