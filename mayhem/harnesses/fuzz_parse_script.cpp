// Text script assembler ParseScript (bitcoin-tx outscript=/script tests) and the
// disassemblers FormatScript / ScriptToAsmStr on its output.
#include "fuzz_init.h"
#include "core_io.h"
#include "script/script.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz_init();
    const std::string s(reinterpret_cast<const char*>(data), size);
    CScript script;
    try
    {
        script = ParseScript(s);
    }
    catch(const std::exception&)
    {
        return 0;
    }
    (void)FormatScript(script);
    (void)ScriptToAsmStr(script, false);
    (void)ScriptToAsmStr(script, true);
    return 0;
}
