// Double-spend callback message carried in a transaction's OP_RETURN output
// (DSCallbackMsg(const CScript&)): version byte, IP address list, input indices.
#include "fuzz_init.h"
#include "double_spend/dscallback_msg.h"
#include "script/script.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    const CScript script(data, data + size);
    try
    {
        const DSCallbackMsg msg{script};
        for(const auto& a : msg.GetAddresses())
            (void)DSCallbackMsg::IPAddrToString(a);
        (void)msg.GetInputs();
        (void)msg.GetProtocolVersion();
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
