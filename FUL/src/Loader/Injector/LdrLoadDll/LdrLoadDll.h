#pragma once
#include "../../../Utils/Utils.h"
#include "../../../LaunchInfo.h"

namespace LdrLoad
{
    // Loads a DLL via ntdll!LdrLoadDll (bypasses kernel32 LoadLibrary hooks).
    bool Inject(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);
}
