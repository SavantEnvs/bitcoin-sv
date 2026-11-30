// filterload / merkleblock P2P payloads: CBloomFilter deserialization + size checks + matching
// (IsRelevantAndUpdate on a deserialized tx), and CPartialMerkleTree / CMerkleBlock
// deserialization + ExtractMatches tree traversal. Byte 0 selects the payload.
#include "fuzz_init.h"
#include "bloom.h"
#include "merkleblock.h"
#include "primitives/transaction.h"
#include "streams.h"
#include "version.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    if(size < 1) return 0;
    const uint8_t sel = data[0];
    CDataStream ds(reinterpret_cast<const char*>(data) + 1, reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    try
    {
        if(sel & 1)
        {
            CBloomFilter filter;
            ds >> filter;
            // The node rejects (bans) a filterload that fails IsWithinSizeConstraints before use.
            if(!filter.IsWithinSizeConstraints()) return 0;
            CMutableTransaction mtx;
            ds >> mtx;
            const CTransaction tx(mtx);
            (void)filter.IsRelevantAndUpdate(tx);
            (void)filter.contains(tx.GetId());
        }
        else if(sel & 2)
        {
            CMerkleBlock mb;
            ds >> mb;
            std::vector<uint256> match;
            std::vector<unsigned int> idx;
            (void)mb.txn.ExtractMatches(match, idx);
        }
        else
        {
            CPartialMerkleTree pmt;
            ds >> pmt;
            std::vector<uint256> match;
            std::vector<unsigned int> idx;
            (void)pmt.ExtractMatches(match, idx);
        }
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
