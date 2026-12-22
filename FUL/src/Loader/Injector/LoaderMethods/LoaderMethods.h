#pragma once
#include "../../../Utils/Utils.h"
#include "../../../LaunchInfo.h"

// Loader-based injection methods ported from BlackBox (x64 targets).
// Every function loads `dllPath` into `hTarget`, applies `cloak` once the module
// is resident, and returns true on success. Errors are reported via exceptions
// or false with a Log:: entry, matching the existing injector modules.
namespace LoaderMethods
{
    // Classic kernel32!LoadLibraryW via CreateRemoteThread.
    bool LoadLibraryMethod(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);

    // ntdll!LdrLoadDll via a remote native stub (see LdrLoadDll module).
    bool LdrLoadDll(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);

    // Native NtCreateThreadEx running a LoadLibraryW stub, with optional
    // THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER.
    bool NtCreateThreadEx(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);

    // Thread context redirection to LoadLibraryW, then context restoration.
    bool ThreadHijack(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);

    // Threadless user-mode APC queued on every target thread.
    bool APC(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak);
}
