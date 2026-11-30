// revokemid P2P message: deserialization and signature verification (VerifySignatures).
#include "fuzz_init.h"
#include "miner_id/revokemid.h"
#include "streams.h"
#include "version.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    CDataStream ds(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    RevokeMid msg;
    try
    {
        ds >> msg;
    }
    catch(const std::exception&)
    {
        return 0;
    }
    (void)msg.VerifySignatures();
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << msg;
    return 0;
}
