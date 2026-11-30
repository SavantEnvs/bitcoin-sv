// peers.dat body: CAddrMan::Unserialize (bucket rebuild, new/tried tables, CAddrInfo), then
// consistency Check, Select and GetAddr. The random context is made deterministic per input
// (as src/test/addrman_tests.cpp does) so each result depends only on the input.
#include "fuzz_init.h"
#include "addrman.h"
#include "clientversion.h"
#include "streams.h"

class FuzzAddrMan : public CAddrMan
{
public:
    void MakeDeterministic()
    {
        nKey.SetNull();
        insecure_rand = FastRandomContext(true);
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    CDataStream ds(reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size,
                   SER_DISK, CLIENT_VERSION);
    FuzzAddrMan am;
    am.MakeDeterministic();
    try
    {
        ds >> am;
    }
    catch(const std::exception&)
    {
        return 0;
    }
    am.Check();
    if(am.size() > 0)
    {
        (void)am.Select(false);
        (void)am.Select(true);
        (void)am.GetAddr();
    }
    return 0;
}
