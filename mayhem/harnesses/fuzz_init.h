// Shared one-time setup for the bitcoin-sv harnesses (mirrors the minimal parts of
// src/test/test_bitcoin.cpp BasicTestingSetup). Nothing set here is changed per input.
#pragma once
#include "chainparams.h"
#include "chainparamsbase.h"
#include "config.h"
#include "logging.h"
#include "random.h"
#include <cstdint>
#include <cstddef>
#include <string>

static inline Config& fuzz_init()
{
    static bool done = false;
    if(!done)
    {
        done = true;
        GetLogger().SetPrintToDebugLog(false);
        SelectParams(CBaseChainParams::MAIN);
        auto& cfg = GlobalConfig::GetModifiableGlobalConfig();
        cfg.SetDefaultBlockSizeParams(Params().GetDefaultBlockSizeParams());
    }
    return GlobalConfig::GetConfig();
}
