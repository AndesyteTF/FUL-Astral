#pragma once
#include <cstdint>
#include <string>

enum class LoadMethod : int
{
    LoadLib = 0,
    ManualMap = 1,
    LdrLoadDll = 2,
    NtCreateThreadEx = 3,
    ThreadHijack = 4,
    APC = 5,
};

struct CloakOptions
{
    bool ErasePE = true;        // zero PE headers in target after load/map
    bool FakePE = false;        // replace headers with ntdll's PE header instead of erasing
    bool HideModule = false;    // unlink module from PEB lists (loader-based methods)
    bool HideThread = false;    // hide created/used thread from debugger
    bool Scramble = false;      // scramble PE before injection
};

struct LaunchInfo
{
	bool Silent = false;   // -silent: mute the loader music playback
    bool Offline = false;  // -offline: skip login (requires a prior login)
    bool Secure = false;   // -secure: force the VACSAFE bypass even if already active
    bool NoBypass = false; // -nobypass: never run the VAC bypass (user has their own)
    bool UseLL = false;
    bool Debug = false;
    bool Cache = false;
    // ManualMap suboption from the product screen: false = "Standard" (classic
    // CreateRemoteThread), true = "Ultra" (hijack an existing game thread).
    bool HijackThread = false;
    // Opt-in ManualMap static TLS registration via ntdll!LdrpHandleTlsData.
    // Only when true is the matching ntdll PDB fetched from Microsoft.
    bool StaticTls = false;

    // Injection method selected on the product screen.
    LoadMethod Method = LoadMethod::ManualMap;
    CloakOptions Cloak{};

    std::wstring File;
    std::wstring URL;

    int Product = 0;     // index into the DLLs found next to the loader (first one by default)

    // When true, do not fall back to a bundled/local payload if the URL download fails.
    bool NoLocalFallback = false;

    // Optional: when the downloaded payload is a ZIP, extract this DLL name from it.
    std::string DllName;
};
