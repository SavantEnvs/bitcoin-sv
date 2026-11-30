// Small P2P message payloads (addr, inv/getdata, getheaders/getblocks locator, headers,
// protoconf, version-message CService/CNetAddr fields). Byte 0 selects the payload type.
#include "fuzz_init.h"
#include "net/netaddress.h"
#include "primitives/block.h"
#include "protocol.h"
#include "streams.h"
#include "version.h"
#include <vector>

template <typename T>
static void roundtrip(CDataStream& ds)
{
    T t;
    ds >> t;
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << t;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    if(size < 1) return 0;
    const uint8_t sel = data[0];
    CDataStream ds(reinterpret_cast<const char*>(data) + 1, reinterpret_cast<const char*>(data) + size,
                   SER_NETWORK, PROTOCOL_VERSION);
    try
    {
        switch(sel % 8)
        {
        case 0: {
            std::vector<CAddress> v;
            ds >> v;
            for(const auto& a : v) { (void)a.ToString(); (void)a.IsRoutable(); (void)a.GetGroup(); }
            break;
        }
        case 1: {
            std::vector<CInv> v;
            ds >> v;
            for(const auto& i : v) { (void)i.ToString(); (void)i.GetCommand(); }
            break;
        }
        case 2: {
            CBlockLocator loc;
            ds >> loc;
            (void)loc.IsNull();
            break;
        }
        case 3: {
            std::vector<CBlockHeader> v;
            ds >> v;
            for(const auto& h : v) (void)h.GetHash();
            break;
        }
        case 4: roundtrip<CProtoconf>(ds); break;
        case 5: {
            CMessageHeader hdr(Params().NetMagic());
            ds >> hdr;
            (void)hdr.IsValid(config);
            (void)hdr.IsOversized(config);
            (void)hdr.GetCommand();
            break;
        }
        case 6: {
            CService svc;
            ds >> svc;
            (void)svc.ToString();
            (void)svc.IsValid();
            (void)svc.GetKey();
            break;
        }
        default: {
            CAddress a;
            ds >> a;
            (void)a.ToStringIP();
            (void)a.IsLocal();
            break;
        }
        }
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
