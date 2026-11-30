// Compact block relay (BIP152): cmpctblock payload (CBlockHeaderAndShortTxIDs) ->
// PartiallyDownloadedBlock::InitData, then the blocktxn payload (BlockTransactions) ->
// FillBlock, which the node applies when a peer answers a getblocktxn. The pool is empty and
// never modified, so state is not carried between inputs.
#include "fuzz_init.h"
#include "blockencodings.h"
#include "primitives/block.h"
#include "streams.h"
#include "txmempool.h"
#include "version.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    static CTxMemPool* pool = new CTxMemPool();
    CDataStream ds(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    try
    {
        CBlockHeaderAndShortTxIDs cmpct;
        ds >> cmpct;
        (void)cmpct.BlockTxCount();
        PartiallyDownloadedBlock pdb(config, pool);
        if(pdb.InitData(cmpct, {}) != READ_STATUS_OK) return 0;
        BlockTransactions resp;
        ds >> resp;
        CBlock block;
        (void)pdb.FillBlock(block, resp.txn, 1);
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
