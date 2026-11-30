// dsdetected P2P message: deserialization (block details, headers, merkle proofs) and the
// validation the node applies (IsValid -> fork count, header chains, common ancestor,
// double-spend merkle proofs), plus sort_hasher / MaxForkLength on valid messages.
#include "fuzz_init.h"
#include "double_spend/dsdetected_message.h"
#include "streams.h"
#include "version.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    CDataStream ds(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    DSDetected msg;
    try
    {
        ds >> msg;
    }
    catch(const std::exception&)
    {
        return 0;
    }
    for(const auto& bd : msg)
    {
        (void)FormsChain(bd.mBlockHeaders);
        (void)ContainsDuplicateHeaders(bd.mBlockHeaders);
    }
    if(IsValid(msg))
    {
        (void)sort_hasher(msg);
        (void)MaxForkLength(msg);
        (void)AreTxsUnique(msg);
    }
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << msg;
    return 0;
}
