// Transaction deserialization (tx P2P message / decoderawtransaction / bitcoin-tx hex input),
// then the JSON/hex writers that decoderawtransaction runs on it, and a re-serialization round trip.
#include "fuzz_init.h"
#include "core_io.h"
#include "primitives/transaction.h"
#include "protocol_era.h"
#include "rpc/jsonwriter.h"
#include "rpc/text_writer.h"
#include "streams.h"
#include "version.h"
#include <cassert>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    CDataStream ds(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction mtx;
    try
    {
        ds >> mtx;
    }
    catch(const std::exception&)
    {
        return 0;
    }
    const CTransaction tx(mtx);
    (void)tx.GetId();
    (void)tx.GetTotalSize();
    (void)tx.IsCoinBase();
    (void)tx.ToString();
    try
    {
        for(ProtocolEra era : {ProtocolEra::PreGenesis, ProtocolEra::PostGenesis, ProtocolEra::PostChronicle})
        {
            CStringWriter sw;
            {
                CJSONWriter jw(sw, false);
                TxToJSON(tx, uint256(), era, 0, jw);
            }
        }
    }
    catch(const std::exception&)
    {
    }
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << tx;
    CDataStream again(out.begin(), out.end(), SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction mtx2;
    again >> mtx2;
    assert(CTransaction(mtx2).GetId() == tx.GetId());
    return 0;
}
