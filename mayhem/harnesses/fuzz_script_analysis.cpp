// Raw script bytes (any tx output/input script) through the analysis API applied to every
// relayed transaction: Solver, ExtractDestinations, IsStandardOutput, sigop counting,
// push-only / unspendable checks, opcode iteration and disassembly.
#include "fuzz_init.h"
#include "core_io.h"
#include "protocol_era.h"
#include "script/script.h"
#include "script/standard.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const Config& config = fuzz_init();
    const CScript script(data, data + size);
    for(ProtocolEra era : {ProtocolEra::PreGenesis, ProtocolEra::PostGenesis, ProtocolEra::PostChronicle})
    {
        txnouttype type;
        std::vector<std::vector<uint8_t>> sols;
        (void)Solver(script, era, type, sols);
        std::vector<CTxDestination> dests;
        int nReq = 0;
        (void)ExtractDestinations(script, era, type, dests, nReq);
        bool err = false;
        (void)script.GetSigOpCount(true, era, err);
        (void)script.GetSigOpCount(false, era, err);
        (void)script.IsUnspendable(era);
    }
    txnouttype type;
    (void)IsStandardOutput(config.GetConfigScriptPolicy(), script, 1, type);
    (void)IsStandardOutput(config.GetConfigScriptPolicy(), script, 1000000, type);
    (void)script.IsPushOnly();
    CScript::const_iterator pc = script.begin();
    opcodetype op;
    std::vector<uint8_t> push;
    while(pc < script.end() && script.GetOp(pc, op, push)) {}
    (void)ScriptToAsmStr(script, true);
    (void)FormatScript(script);
    return 0;
}
