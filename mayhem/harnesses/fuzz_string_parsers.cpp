// Text value parsers for bitcoin.conf / command-line / RPC arguments: numeric host:port and
// subnet lookup (no DNS), money amounts, hex/base64/base32, integer/double parsing, uint256.
#include "fuzz_init.h"
#include "amount.h"
#include "net/netaddress.h"
#include "net/netbase.h"
#include "uint256.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    const std::string s(reinterpret_cast<const char*>(data), size);
    const CService svc = LookupNumeric(s.c_str(), 8333);
    (void)svc.ToString();
    CSubNet sub;
    if(LookupSubNet(s.c_str(), sub))
    {
        (void)sub.ToString();
        (void)sub.Match(svc);
    }
    int port = 0;
    std::string host;
    SplitHostPort(s, port, host);
    Amount amt;
    if(ParseMoney(s, amt)) (void)FormatMoney(amt);
    bool invalid = false;
    (void)DecodeBase64(s.c_str(), &invalid);
    (void)DecodeBase32(s.c_str(), &invalid);
    (void)ParseHex(s);
    (void)IsHex(s);
    int32_t i32; int64_t i64; uint32_t u32; double d;
    (void)ParseInt32(s, &i32);
    (void)ParseInt64(s, &i64);
    (void)ParseUInt32(s, &u32);
    (void)ParseDouble(s, &d);
    (void)uint256S(s);
    (void)SanitizeString(s);
    return 0;
}
