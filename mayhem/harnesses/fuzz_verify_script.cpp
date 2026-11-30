// Script interpreter via the public libbitcoinconsensus API
// (bitcoinconsensus_verify_script_with_amount): tx deserialization, VerifyScript/EvalScript,
// script numbers, LimitedStack, sighash.
// Layout: flags(4 LE) amount(8 LE) nIn(1) spkLen(2 LE) scriptPubKey[spkLen] serialized-tx[rest].
#include "fuzz_init.h"
#include "script/bitcoinconsensus.h"
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    if(size < 15) return 0;
    uint32_t flags; int64_t amount; uint16_t spkLen;
    memcpy(&flags, data, 4);
    memcpy(&amount, data + 4, 8);
    const unsigned nIn = data[12];
    memcpy(&spkLen, data + 13, 2);
    data += 15; size -= 15;
    if(spkLen > size) spkLen = static_cast<uint16_t>(size);
    const uint8_t* spk = data;
    const uint8_t* tx = data + spkLen;
    const size_t txLen = size - spkLen;
    bitcoinconsensus_error err;
    (void)bitcoinconsensus_verify_script_with_amount(config, spk, spkLen, amount, tx,
                                                     static_cast<unsigned>(txLen), nIn, flags, &err);
    (void)bitcoinconsensus_verify_script(config, spk, spkLen, tx,
                                         static_cast<unsigned>(txLen), nIn, flags, &err);
    return 0;
}
