#pragma once
#include "../../../Utils/Utils.h"
#include "../../../LaunchInfo.h"

namespace Stealth
{
    // Erase DOS/NT headers of a module in the target process.
    bool EraseRemotePE(HANDLE hTarget, uintptr_t base);

    // Replace the module's header region with the local ntdll PE headers,
    // patching ImageBase to `base`. `targetHeaderSize` bounds the write so
    // section data is never overwritten.
    bool FakeRemotePE(HANDLE hTarget, uintptr_t base, size_t targetHeaderSize);

    // Unlink a module from PEB loader lists (x64). Defeats basic module walks.
    bool HideModuleFromPEB(HANDLE hTarget, uintptr_t base);

    // Apply NtSetInformationThread(ThreadHideFromDebugger) to a thread.
    bool HideThreadFromDebugger(HANDLE hThread);

    // Find the base address of a loaded module in a remote process (x64).
    uintptr_t FindRemoteModuleBase(HANDLE hTarget, const std::wstring& moduleName);

    // Apply post-injection cloaking for loader-based methods (module must be loaded).
    void ApplyPostInjectionCloak(HANDLE hTarget, HANDLE hThread, uintptr_t moduleBase,
                                 const CloakOptions& cloak, bool isManualMap);
}
