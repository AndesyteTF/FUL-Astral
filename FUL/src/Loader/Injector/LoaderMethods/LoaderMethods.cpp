#include "LoaderMethods.h"
#include "../Stealth/Stealth.h"
#include "../LdrLoadDll/LdrLoadDll.h"

#include <winternl.h>
#include <tlhelp32.h>
#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <vector>

#pragma comment(lib, "ntdll.lib")

namespace
{
    constexpr ULONG64 kPendingFlag = ~0ULL;
    constexpr DWORD kLoadTimeoutMs = 15000;
    constexpr DWORD kHijackTimeoutMs = 5000;
    constexpr DWORD kApcTimeoutMs = 6000;
    constexpr DWORD kThreadHideFromDebuggerFlag = 0x00000004; // THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER

    using NtCreateThreadEx_t = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
        PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);

    struct RemotePath
    {
        BYTE* base = nullptr;
        ULONG64 doneAddr = 0;   // receives HMODULE (or kPendingFlag until finished)
        ULONG64 pathAddr = 0;
        SIZE_T size = 0;
    };

    ULONG64 ResolveLoadLibraryW()
    {
        const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        return kernel ? reinterpret_cast<ULONG64>(GetProcAddress(kernel, "LoadLibraryW")) : 0;
    }

    std::wstring FullPath(const std::wstring& dllPath)
    {
        if (!std::filesystem::exists(dllPath))
            throw std::invalid_argument("Injection: DLL path does not exist");
        return std::filesystem::absolute(dllPath).wstring();
    }

    std::wstring FileNameOf(const std::wstring& path)
    {
        return std::filesystem::path(path).filename().wstring();
    }

    void WriteBytes(HANDLE h, ULONG64 addr, const void* data, size_t len)
    {
        SIZE_T written = 0;
        if (!WriteProcessMemory(h, reinterpret_cast<LPVOID>(addr), data, len, &written) || written != len)
            throw std::runtime_error("Injection: WriteProcessMemory failed");
    }

    void ReadBytes(HANDLE h, ULONG64 addr, void* out, size_t len)
    {
        SIZE_T got = 0;
        if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(addr), out, len, &got) || got != len)
            throw std::runtime_error("Injection: ReadProcessMemory failed");
    }

    template<typename T>
    void WriteT(HANDLE h, ULONG64 addr, const T& v) { WriteBytes(h, addr, &v, sizeof(v)); }
    template<typename T>
    void ReadT(HANDLE h, ULONG64 addr, T& v) { ReadBytes(h, addr, &v, sizeof(v)); }

    // Allocates [done:8][path:NUL-terminated wchar_t] in the target.
    RemotePath AllocRemotePath(HANDLE hTarget, const std::wstring& fullPath)
    {
        const size_t pathBytes = (fullPath.size() + 1) * sizeof(wchar_t);
        const size_t total = sizeof(ULONG64) + pathBytes;
        BYTE* base = static_cast<BYTE*>(VirtualAllocEx(hTarget, nullptr, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!base)
            throw std::runtime_error("Injection: VirtualAllocEx failed for DLL path");

        RemotePath r;
        r.base = base;
        r.doneAddr = reinterpret_cast<ULONG64>(base);
        r.pathAddr = r.doneAddr + sizeof(ULONG64);
        r.size = total;
        WriteT(hTarget, r.doneAddr, kPendingFlag);
        WriteBytes(hTarget, r.pathAddr, fullPath.c_str(), pathBytes);
        return r;
    }

    // Emits a position-independent x64 stub calling LoadLibraryW(pathAddr)
    // and storing its result into [doneAddr]. Returns the thread exit value.
    Binary BuildLoadLibraryStub(ULONG64 loadLibW, ULONG64 pathAddr, ULONG64 doneAddr, bool spin)
    {
        Binary code;
        const auto b = [&](BYTE v) { code.push_back(v); };
        const auto imm64 = [&](ULONG64 v) { for (int i = 0; i < 8; ++i) b(static_cast<BYTE>((v >> (i * 8)) & 0xFF)); };
        const auto movRax = [&](ULONG64 v) { b(0x48); b(0xB8); imm64(v); };
        const auto movRcx = [&](ULONG64 v) { b(0x48); b(0xB9); imm64(v); };

        if (spin)
        {
            // Thread hijack enters at an arbitrary RSP: align to 16 and provide
            // 32 bytes of shadow space before calling LoadLibraryW.
            b(0x48); b(0x83); b(0xE4); b(0xF0);   // and rsp, -16
            b(0x48); b(0x83); b(0xEC); b(0x20);   // sub rsp, 0x20
        }
        else
        {
            // Thread entry RSP is 8 mod 16; 0x28 aligns it and reserves shadow space.
            b(0x48); b(0x83); b(0xEC); b(0x28);   // sub rsp, 0x28
        }
        movRcx(pathAddr);                          // mov rcx, pathAddr
        movRax(loadLibW);                          // mov rax, LoadLibraryW
        b(0xFF); b(0xD0);                          // call rax
        movRcx(doneAddr);                          // mov rcx, doneAddr
        b(0x48); b(0x89); b(0x01);                 // mov [rcx], rax
        if (spin)
        {
            b(0xEB); b(0xFE);                      // spin: jmp spin (never returns)
        }
        else
        {
            b(0x48); b(0x83); b(0xC4); b(0x28);   // add rsp, 0x28
            b(0xC3);                               // ret (rax = HMODULE)
        }
        return code;
    }

    // Candidate threads for hijacking: threads whose start address lies in the
    // main executable first, then other module-started threads, capped at 8.
    static std::vector<DWORD> PickHijackThreads(HANDLE hTarget)
    {
        const DWORD pid = GetProcessId(hTarget);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return {};

        std::vector<DWORD> primary, secondary;
        THREADENTRY32 te = {};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te))
        {
            do
            {
                if (te.th32OwnerProcessID != pid || te.th32ThreadID == 0) continue;

                ULONG64 start = 0;
                HANDLE th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                if (th)
                {
                    ULONG retLen = 0;
                    // ThreadQuerySetWin32StartAddress = 9
                    if (NT_SUCCESS(NtQueryInformationThread(th, static_cast<THREADINFOCLASS>(9),
                                                            &start, sizeof(start), &retLen)))
                    {
                        // A start address of 0 (system workers) is a poor candidate.
                        if (start != 0) primary.push_back(te.th32ThreadID);
                    }
                    CloseHandle(th);
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);

        // Prefer the lowest TIDs (main/early threads) within each group.
        std::sort(primary.begin(), primary.end());
        if (primary.size() > 8) primary.resize(8);
        return primary;
    }

}

bool LoaderMethods::LoadLibraryMethod(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    const std::wstring full = FullPath(dllPath);
    const ULONG64 loadLibW = ResolveLoadLibraryW();
    if (!loadLibW)
        throw std::runtime_error("LoadLibrary: could not resolve kernel32!LoadLibraryW");

    const RemotePath remote = AllocRemotePath(hTarget, full);
    HANDLE hThread = CreateRemoteThread(hTarget, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLibW),
        reinterpret_cast<LPVOID>(remote.pathAddr), 0, nullptr);
    if (!hThread)
    {
        VirtualFreeEx(hTarget, remote.base, 0, MEM_RELEASE);
        throw std::runtime_error("LoadLibrary: CreateRemoteThread failed");
    }

    if (cloak.HideThread)
        Stealth::HideThreadFromDebugger(hThread);

    Log::Info("LoadLibrary: waiting for remote LoadLibraryW...");
    WaitForSingleObject(hThread, kLoadTimeoutMs);

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    VirtualFreeEx(hTarget, remote.base, 0, MEM_RELEASE);

    uintptr_t base = Stealth::FindRemoteModuleBase(hTarget, FileNameOf(full));
    if (!base && exitCode != 0 && exitCode != kPendingFlag)
        base = static_cast<uintptr_t>(exitCode);
    if (!base)
        throw std::runtime_error("LoadLibrary: module not present after LoadLibraryW returned");

    Log::Info("LoadLibrary: module loaded @ 0x{:X}", base);
    Stealth::ApplyPostInjectionCloak(hTarget, nullptr, base, cloak, false);
    return true;
}

bool LoaderMethods::LdrLoadDll(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    return LdrLoad::Inject(hTarget, FullPath(dllPath), cloak);
}

bool LoaderMethods::NtCreateThreadEx(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    const std::wstring full = FullPath(dllPath);
    const ULONG64 loadLibW = ResolveLoadLibraryW();
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto pNtCreateThreadEx = ntdll
        ? reinterpret_cast<NtCreateThreadEx_t>(GetProcAddress(ntdll, "NtCreateThreadEx")) : nullptr;
    if (!loadLibW || !pNtCreateThreadEx)
        throw std::runtime_error("NtCreateThreadEx: failed to resolve native APIs");

    const size_t dataSize = sizeof(ULONG64) + (full.size() + 1) * sizeof(wchar_t);
    // Keep the stub on its own page so it can be RX while the data page stays RW.
    const size_t stubOff = (dataSize + 0xFFF) & ~static_cast<size_t>(0xFFF);
    BYTE* block = static_cast<BYTE*>(VirtualAllocEx(hTarget, nullptr, stubOff + 0x1000,
                                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!block)
        throw std::runtime_error("NtCreateThreadEx: failed to allocate remote memory");

    const ULONG64 doneAddr = reinterpret_cast<ULONG64>(block);
    const ULONG64 pathAddr = doneAddr + sizeof(ULONG64);
    const ULONG64 stubAddr = reinterpret_cast<ULONG64>(block + stubOff);
    const Binary stub = BuildLoadLibraryStub(loadLibW, pathAddr, doneAddr, false);

    HANDLE hThread = nullptr;
    bool ok = false;
    do
    {
        WriteT(hTarget, doneAddr, kPendingFlag);
        SIZE_T written = 0;
        if (!WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(pathAddr), full.c_str(),
                                (full.size() + 1) * sizeof(wchar_t), &written) ||
            written != (full.size() + 1) * sizeof(wchar_t)) break;
        if (!WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(stubAddr), stub.data(), stub.size(), nullptr)) break;

        DWORD oldProt = 0;
        if (!VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(stubAddr), 0x1000, PAGE_EXECUTE_READ, &oldProt)) break;

        const ULONG flags = cloak.HideThread ? kThreadHideFromDebuggerFlag : 0;
        const NTSTATUS st = pNtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, nullptr, hTarget,
            reinterpret_cast<PVOID>(stubAddr), nullptr, flags, 0, 0, 0, nullptr);
        if (!NT_SUCCESS(st))
        {
            Log::Warn("NtCreateThreadEx: native call failed: 0x{:X}", static_cast<unsigned>(st));
            break;
        }
        ok = true;
    } while (false);

    if (!ok)
    {
        VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);
        throw std::runtime_error("NtCreateThreadEx: failed to start native remote thread");
    }

    if (cloak.HideThread)
        Stealth::HideThreadFromDebugger(hThread);

    Log::Info("NtCreateThreadEx: waiting for remote loader...");
    WaitForSingleObject(hThread, kLoadTimeoutMs);
    CloseHandle(hThread);

    ULONG64 base = 0;
    ReadT(hTarget, doneAddr, base);
    VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);

    uintptr_t moduleBase = (base != 0 && base != kPendingFlag)
        ? static_cast<uintptr_t>(base)
        : Stealth::FindRemoteModuleBase(hTarget, FileNameOf(full));
    if (!moduleBase)
        throw std::runtime_error("NtCreateThreadEx: module not present after thread finished");

    Log::Info("NtCreateThreadEx: module loaded @ 0x{:X}", moduleBase);
    Stealth::ApplyPostInjectionCloak(hTarget, nullptr, moduleBase, cloak, false);
    return true;
}

bool LoaderMethods::ThreadHijack(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    const std::wstring full = FullPath(dllPath);
    const ULONG64 loadLibW = ResolveLoadLibraryW();
    if (!loadLibW)
        throw std::runtime_error("ThreadHijack: could not resolve kernel32!LoadLibraryW");

    const std::vector<DWORD> tids = PickHijackThreads(hTarget);
    if (tids.empty())
        throw std::runtime_error("ThreadHijack: no hijackable thread found in target");

    constexpr DWORD kThreadAccess = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
        THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION | THREAD_SET_INFORMATION;

    std::wstring lastError;
    for (DWORD tid : tids)
    {
        HANDLE hThread = OpenThread(kThreadAccess, FALSE, tid);
        if (!hThread) continue;

        const DWORD prev = SuspendThread(hThread);
        if (prev == 0xFFFFFFFF || prev != 0)
        {
            if (prev == 0) ResumeThread(hThread);
            CloseHandle(hThread);
            continue;
        }

        CONTEXT saved = {};
        saved.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(hThread, &saved))
        {
            ResumeThread(hThread);
            CloseHandle(hThread);
            continue;
        }

        // Layout: [ctx:sizeof(CONTEXT)][done:8][path] on RW page(s),
        // followed by a page-aligned RX stub page.
        const SIZE_T ctxOff = 0;
        const SIZE_T doneOff = ctxOff + sizeof(CONTEXT);
        const SIZE_T pathOff = doneOff + sizeof(ULONG64);
        const size_t pathBytes = (full.size() + 1) * sizeof(wchar_t);
        const SIZE_T stubOff = (pathOff + pathBytes + 0xFFF) & ~static_cast<SIZE_T>(0xFFF);
        const SIZE_T total = stubOff + 0x1000;

        BYTE* block = static_cast<BYTE*>(VirtualAllocEx(hTarget, nullptr, total,
                                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!block)
        {
            ResumeThread(hThread);
            CloseHandle(hThread);
            continue;
        }

        const ULONG64 baseAddr = reinterpret_cast<ULONG64>(block);
        const ULONG64 doneAddr = baseAddr + doneOff;
        const ULONG64 pathAddr = baseAddr + pathOff;
        const ULONG64 stubAddr = baseAddr + stubOff;
        const Binary stub = BuildLoadLibraryStub(loadLibW, pathAddr, doneAddr, true);
        if (stub.size() > 0x1000)
        {
            VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);
            ResumeThread(hThread);
            CloseHandle(hThread);
            throw std::runtime_error("ThreadHijack: stub overflow");
        }

        bool armed = WriteProcessMemory(hTarget, block + ctxOff, &saved, sizeof(saved), nullptr) != 0 &&
                     WriteProcessMemory(hTarget, block + doneOff, &kPendingFlag, sizeof(kPendingFlag), nullptr) != 0 &&
                     WriteProcessMemory(hTarget, block + pathOff, full.c_str(), pathBytes, nullptr) != 0 &&
                     WriteProcessMemory(hTarget, block + stubOff, stub.data(), stub.size(), nullptr) != 0;
        DWORD unused = 0;
        if (armed)
        {
            armed = VirtualProtectEx(hTarget, block + stubOff, 0x1000, PAGE_EXECUTE_READ, &unused) != 0;
        }
        if (armed)
        {
            CONTEXT redirect = saved;
            redirect.Rip = stubAddr;
            redirect.ContextFlags = CONTEXT_CONTROL;
            armed = SetThreadContext(hThread, &redirect) != 0;
        }

        if (!armed)
        {
            CONTEXT restore = saved;
            SetThreadContext(hThread, &restore);
            ResumeThread(hThread);
            VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);
            CloseHandle(hThread);
            lastError = L"failed to arm hijack stub";
            continue;
        }

        ResumeThread(hThread);
        Log::Info("ThreadHijack: waiting for hijacked thread {}...", tid);

        ULONG64 result = kPendingFlag;
        const DWORD start = GetTickCount();
        while (GetTickCount() - start < kHijackTimeoutMs)
        {
            ReadT(hTarget, doneAddr, result);
            if (result != kPendingFlag) break;
            Sleep(20);
        }

        if (result == kPendingFlag)
        {
            // Timeout: only safe to restore if the stub never entered LoadLibraryW.
            if (SuspendThread(hThread) != 0xFFFFFFFF)
            {
                CONTEXT cur = {};
                cur.ContextFlags = CONTEXT_CONTROL;
                const bool atEntry = GetThreadContext(hThread, &cur) && cur.Rip == stubAddr;
                if (atEntry)
                {
                    CONTEXT restore = saved;
                    SetThreadContext(hThread, &restore);
                    ResumeThread(hThread);
                    VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);
                    CloseHandle(hThread);
                    lastError = L"thread parked in a kernel wait and never ran the stub";
                    continue;
                }
                // Stub is executing (or blocked inside LoadLibraryW): restoring
                // the context would abandon the loader lock. Leave it untouched.
                Log::Error("ThreadHijack: thread {} is still inside the loader; leaving it and the stub intact", tid);
                CloseHandle(hThread);
                throw std::runtime_error("ThreadHijack: hijacked thread blocked inside LoadLibrary/DllMain");
            }
            CloseHandle(hThread);
            lastError = L"timed out and could not be suspended";
            continue;
        }

        // Done flag set: re-suspend and restore the original context.
        if (SuspendThread(hThread) == 0xFFFFFFFF)
        {
            CloseHandle(hThread);
            throw std::runtime_error("ThreadHijack: failed to re-suspend hijacked thread for restore");
        }
        CONTEXT restore = saved;
        if (!SetThreadContext(hThread, &restore))
        {
            ResumeThread(hThread);
            CloseHandle(hThread);
            throw std::runtime_error("ThreadHijack: failed to restore thread context");
        }
        ResumeThread(hThread);
        if (cloak.HideThread)
            Stealth::HideThreadFromDebugger(hThread);
        CloseHandle(hThread);
        Sleep(120);
        VirtualFreeEx(hTarget, block, 0, MEM_RELEASE);

        uintptr_t moduleBase = Stealth::FindRemoteModuleBase(hTarget, FileNameOf(full));
        if (!moduleBase && result != 0)
            moduleBase = static_cast<uintptr_t>(result);
        if (!moduleBase)
            throw std::runtime_error("ThreadHijack: LoadLibraryW ran but the module is not loaded");

        Log::Info("ThreadHijack: module loaded @ 0x{:X} via thread {}", moduleBase, tid);
        Stealth::ApplyPostInjectionCloak(hTarget, nullptr, moduleBase, cloak, false);
        return true;
    }

    throw std::runtime_error("ThreadHijack: no candidate thread accepted the hijack (" +
                             std::string(lastError.begin(), lastError.end()) + ")");
}

bool LoaderMethods::APC(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    const std::wstring full = FullPath(dllPath);
    const ULONG64 loadLibW = ResolveLoadLibraryW();
    if (!loadLibW)
        throw std::runtime_error("APC: could not resolve kernel32!LoadLibraryW");

    const DWORD pid = GetProcessId(hTarget);
    const RemotePath remote = AllocRemotePath(hTarget, full);

    int queued = 0, total = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE)
    {
        THREADENTRY32 te = {};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te))
        {
            do
            {
                if (te.th32OwnerProcessID != pid) continue;
                ++total;
                HANDLE th = OpenThread(THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                if (th)
                {
                    if (QueueUserAPC(reinterpret_cast<PAPCFUNC>(loadLibW), th,
                                     reinterpret_cast<ULONG_PTR>(remote.pathAddr)) != 0)
                        ++queued;
                    CloseHandle(th);
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    Log::Info("APC: queued LoadLibraryW on {} of {} thread(s)", queued, total);
    if (queued == 0)
    {
        VirtualFreeEx(hTarget, remote.base, 0, MEM_RELEASE);
        throw std::runtime_error("APC: no thread accepted the APC");
    }

    const std::wstring name = FileNameOf(full);
    uintptr_t moduleBase = 0;
    const DWORD start = GetTickCount();
    while (GetTickCount() - start < kApcTimeoutMs)
    {
        moduleBase = Stealth::FindRemoteModuleBase(hTarget, name);
        if (moduleBase)
        {
            // Loader registers the module before DllMain finishes; confirm it
            // was not rejected a moment later.
            Sleep(250);
            moduleBase = Stealth::FindRemoteModuleBase(hTarget, name);
            break;
        }
        Sleep(80);
    }

    if (!moduleBase)
    {
        // An APC may still be pending on a non-alertable thread; leaving the
        // path allocation intact prevents a fault if it runs later.
        throw std::runtime_error("APC was queued but no thread became alertable within 6s");
    }

    VirtualFreeEx(hTarget, remote.base, 0, MEM_RELEASE);
    Log::Info("APC: module loaded @ 0x{:X}", moduleBase);
    Stealth::ApplyPostInjectionCloak(hTarget, nullptr, moduleBase, cloak, false);
    return true;
}
