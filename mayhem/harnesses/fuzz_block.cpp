// Block deserialization (block P2P message / submitblock), merkle root, and the miner-ID /
// miner-info coinbase document discovery the node runs on every received block.
#include "fuzz_init.h"
#include "consensus/merkle.h"
#include "miner_id/miner_id.h"
#include "miner_id/miner_info.h"
#include "primitives/block.h"
#include "streams.h"
#include "version.h"
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    if(size < 4) return 0;
    int32_t height;
    memcpy(&height, data, 4);
    CDataStream ds(reinterpret_cast<const char*>(data) + 4, reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    CBlock block;
    try
    {
        ds >> block;
    }
    catch(const std::exception&)
    {
        return 0;
    }
    bool mutated = false;
    (void)BlockMerkleRoot(block, &mutated);
    (void)block.GetHash();
    (void)block.ToString();
    // The node runs miner-id parsing only on blocks that passed CheckBlock (first tx is coinbase).
    if(!block.vtx.empty() && block.vtx[0]->IsCoinBase())
    {
        try
        {
            (void)FindMinerId(block, height);
        }
        catch(const std::exception&)
        {
        }
        try
        {
            (void)ParseMinerInfo(block);
        }
        catch(const std::exception&)
        {
        }
    }
    return 0;
}
