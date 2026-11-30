// miner-info coinbase output script layouts: ParseMinerInfoScript (miner-info doc output),
// ParseMinerInfoRef (coinbase reference output), VerifyDataScript (data output).
#include "fuzz_init.h"
#include "miner_id/miner_info.h"
#include "miner_id/miner_info_doc.h"
#include "miner_id/miner_info_ref.h"
#include "script/script.h"
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    const std::span<const uint8_t> s(data, size);
    // All three functions assert(IsMinerInfo(script)) as their caller contract
    // (miner_info_doc.cpp / miner_info_ref.cpp / miner_info.cpp: "programming error if false
    // in calling code"); the node only calls them on outputs that pass IsMinerInfo.
    if(!IsMinerInfo(s)) return -1;
    try { (void)ParseMinerInfoScript(s); } catch(const std::exception&) {}
    try { (void)ParseMinerInfoRef(s); } catch(const std::exception&) {}
    try { (void)VerifyDataScript(s); } catch(const std::exception&) {}
    return 0;
}
