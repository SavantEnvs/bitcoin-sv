// Miner ID (v0.1/v0.2) coinbase document JSON validation: parseCoinbaseDocument with the
// document text, signature bytes and height taken from the input.
// Layout: height(4 LE) flags(1) sigLen(1) sig[sigLen] json[rest].
#include "fuzz_init.h"
#include "miner_id/miner_id.h"
#include "primitives/transaction.h"
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    if(size < 6) return 0;
    int32_t height;
    memcpy(&height, data, 4);
    const bool dynamic = data[4] & 1;
    size_t sigLen = data[5];
    data += 6; size -= 6;
    if(sigLen > size) sigLen = size;
    const std::span<const uint8_t> sig(data, sigLen);
    // NUL-terminated copy: UniValue::read(const char*, size_t) reads one byte past an
    // unterminated buffer (see fuzz_miner_info_doc.cpp).
    const std::string json(reinterpret_cast<const char*>(data) + sigLen, size - sigLen);
    MinerId id;
    try
    {
        (void)parseCoinbaseDocument(id, json, sig, COutPoint{}, height, dynamic);
    }
    catch(const std::exception&)
    {
    }
    return 0;
}
