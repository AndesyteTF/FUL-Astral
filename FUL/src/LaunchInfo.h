#pragma once
#include <string>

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

    std::wstring File;
    std::wstring URL;

    int Product = 0;     // index into the DLLs found next to the loader (first one by default)

    // When true, do not fall back to a bundled/local payload if the URL download fails.
    bool NoLocalFallback = false;

    // Optional: when the downloaded payload is a ZIP, extract this DLL name from it.
    std::string DllName;
};
