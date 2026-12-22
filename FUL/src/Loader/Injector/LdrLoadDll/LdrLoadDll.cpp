#include "LdrLoadDll.h"
#include "../Stealth/Stealth.h"

#include <filesystem>
#include <stdexcept>
#include <vector>

namespace
{
    struct UNICODE_STRING64
    {
        USHORT Length;
        USHORT MaximumLength;
        ULONG  Pad;
        ULONG64 Buffer;
    };

    using LdrLoadDll_t = LONG(NTAPI*)(PWCHAR, ULONG, void* /*PUNICODE_STRING*/, PHANDLE);
}

bool LdrLoad::Inject(HANDLE hTarget, const std::wstring& dllPath, const CloakOptions& cloak)
{
    if (!std::filesystem::exists(dllPath))
        throw std::invalid_argument("LdrLoadDll: DLL path does not exist");

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pLdrLoadDll = reinterpret_cast<LdrLoadDll_t>(GetProcAddress(hNtdll, "LdrLoadDll"));
    if (!pLdrLoadDll)
        throw std::runtime_error("LdrLoadDll: could not resolve ntdll!LdrLoadDll");

    const std::wstring fullPath = std::filesystem::absolute(dllPath).wstring();
    if (fullPath.size() >= MAX_PATH)
        throw std::invalid_argument("LdrLoadDll: path too long");

    // Data page: [outHandle(8)][UNICODE_STRING(16)][path buffer]
    // Stub lives on its own RX page so the loader can still write outHandle.
    const size_t pathBytes = (fullPath.size() + 1) * sizeof(wchar_t);
    const size_t layoutSize = sizeof(ULONG64) + sizeof(UNICODE_STRING64) + pathBytes;
    const size_t stubOff = (layoutSize + 0xFFF) & ~static_cast<size_t>(0xFFF);
    BYTE* remote = static_cast<BYTE*>(VirtualAllocEx(hTarget, nullptr, stubOff + 0x1000,
                                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!remote) throw std::runtime_error("LdrLoadDll: VirtualAllocEx failed");

    auto remoteOut = reinterpret_cast<ULONG64>(remote);
    auto remoteUs = reinterpret_cast<ULONG64>(remote + sizeof(ULONG64));
    auto remotePath = remoteUs + sizeof(UNICODE_STRING64);
    auto remoteStub = reinterpret_cast<ULONG64>(remote + stubOff);

    UNICODE_STRING64 us{};
    us.Length = static_cast<USHORT>(fullPath.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>(pathBytes);
    us.Buffer = remotePath;

    ULONG64 zero = 0;
    WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(remoteOut), &zero, sizeof(zero), nullptr);
    WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(remoteUs), &us, sizeof(us), nullptr);
    WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(remotePath), fullPath.c_str(), pathBytes, nullptr);

    // x64 stub: LdrLoadDll(nullptr, 0, &us, &outHandle)
    std::vector<BYTE> stub;
    const auto emit8 = [&](BYTE v) { stub.push_back(v); };
    const auto emit64 = [&](ULONG64 v) {
        for (int i = 0; i < 8; ++i) emit8(static_cast<BYTE>((v >> (i * 8)) & 0xFF));
    };

    emit8(0x48); emit8(0x83); emit8(0xEC); emit8(0x28); // sub rsp, 0x28
    emit8(0x31); emit8(0xC9);                           // xor ecx, ecx (PathToFile)
    emit8(0x31); emit8(0xD2);                           // xor edx, edx (Flags)
    emit8(0x49); emit8(0xB8); emit64(remoteUs);         // mov r8, remoteUs
    emit8(0x49); emit8(0xB9); emit64(remoteOut);        // mov r9, remoteOut
    emit8(0x48); emit8(0xB8); emit64(reinterpret_cast<ULONG64>(pLdrLoadDll));
    emit8(0xFF); emit8(0xD0);                           // call rax
    emit8(0x48); emit8(0x83); emit8(0xC4); emit8(0x28); // add rsp, 0x28
    emit8(0xC3);                                        // ret (NTSTATUS)

    if (!WriteProcessMemory(hTarget, reinterpret_cast<LPVOID>(remoteStub), stub.data(), stub.size(), nullptr))
    {
        VirtualFreeEx(hTarget, remote, 0, MEM_RELEASE);
        throw std::runtime_error("LdrLoadDll: failed to write stub");
    }

    DWORD oldProt = 0;
    VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(remoteStub), 0x1000, PAGE_EXECUTE_READ, &oldProt);

    DWORD tid = 0;
    HANDLE hThread = CreateRemoteThread(hTarget, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteStub), nullptr, 0, &tid);
    if (!hThread)
    {
        VirtualFreeEx(hTarget, remote, 0, MEM_RELEASE);
        throw std::runtime_error("LdrLoadDll: CreateRemoteThread failed");
    }

    if (cloak.HideThread)
        Stealth::HideThreadFromDebugger(hThread);

    Log::Info("LdrLoadDll: waiting for remote loader...");
    WaitForSingleObject(hThread, 10000);
    CloseHandle(hThread);

    ULONG64 outHandle = 0;
    ReadProcessMemory(hTarget, reinterpret_cast<LPCVOID>(remoteOut), &outHandle, sizeof(outHandle), nullptr);
    VirtualFreeEx(hTarget, remote, 0, MEM_RELEASE);

    // Prefer the PEB loader entry's DllBase over the HANDLE returned by LdrLoadDll.
    const uintptr_t moduleBase = Stealth::FindRemoteModuleBase(
        hTarget, std::filesystem::path(fullPath).filename().wstring());
    const uintptr_t base = moduleBase ? moduleBase : static_cast<uintptr_t>(outHandle);
    if (!base)
        throw std::runtime_error("LdrLoadDll: ntdll!LdrLoadDll failed (module handle is null)");

    Log::Info("LdrLoadDll: module loaded @ 0x{:X}", base);
    Stealth::ApplyPostInjectionCloak(hTarget, nullptr, base, cloak, false);
    return true;
}
