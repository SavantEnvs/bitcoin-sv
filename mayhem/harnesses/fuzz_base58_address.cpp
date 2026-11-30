// Address / key text decoding used by every address-taking RPC and bitcoin-tx:
// DecodeBase58(Check), DecodeDestination (+ EncodeDestination round trip), CBitcoinSecret,
// CBitcoinExtKey/ExtPubKey.
#include "fuzz_init.h"
#include "base58.h"
#include "dstencode.h"
#include "key.h"
#include "pubkey.h"
#include "script/standard.h"
#include <cassert>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    const std::string s(reinterpret_cast<const char*>(data), size);
    std::vector<uint8_t> v;
    if(DecodeBase58(s, v))
        (void)EncodeBase58(v.data(), v.data() + v.size());
    // DecodeBase58Check is declared inline in base58.h but defined in base58.cpp, so it is not
    // callable from outside; CBitcoinSecret/CBitcoinExtKey::SetString below reach it.
    const CTxDestination dst = DecodeDestination(s, Params());
    if(IsValidDestination(dst))
    {
        const std::string enc = EncodeDestination(dst, config);
        assert(DecodeDestination(enc, Params()) == dst);
    }
    CBitcoinSecret secret;
    if(secret.SetString(s))
        (void)secret.IsValid();
    CBitcoinExtKey ek;
    if(ek.SetString(s))
        (void)ek.GetKey();
    CBitcoinExtPubKey epk;
    if(epk.SetString(s))
        (void)epk.GetKey();
    return 0;
}
