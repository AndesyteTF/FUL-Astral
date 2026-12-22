#include "Stealth.h"

#include <winternl.h>
#include <tlhelp32.h>
#include <vector>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <cwctype>

#pragma comment(lib, "ntdll.lib")

namespace
{
    using NtSetInformationThread_t = NTSTATUS(NTAPI*)(HANDLE, THREADINFOCLASS, PVOID, ULONG);

    std::wstring ToLower(std::wstring s)
    {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
        return s;
    }

    bool ReadRemote(HANDLE h, uintptr_t addr, void* out, size_t size)
    {
        SIZE_T got = 0;
        return ReadProcessMemory(h, reinterpret_cast<LPCVOID>(addr), out, size, &got) && got == size;
    }

    bool WriteRemote(HANDLE h, uintptr_t addr, const void* data, size_t size)
    {
        SIZE_T got = 0;
        return WriteProcessMemory(h, reinterpret_cast<LPVOID>(addr), data, size, &got) && got == size;
    }

    template<typename T>
    bool ReadRemoteT(HANDLE h, uintptr_t addr, T& out)
    {
        return ReadRemote(h, addr, &out, sizeof(T));
    }

    template<typename T>
    bool WriteRemoteT(HANDLE h, uintptr_t addr, const T& value)
    {
        return WriteRemote(h, addr, &value, sizeof(T));
    }

    struct RemoteUnicodeString64
    {
        USHORT Length;
        USHORT MaximumLength;
        ULONG  Pad;
        ULONG64 Buffer;
    };

    std::wstring ReadRemoteWideString(HANDLE h, ULONG64 buffer, USHORT bytes)
    {
        if (!buffer || bytes == 0) return {};
        std::wstring s(bytes / sizeof(wchar_t), L'\0');
        if (!ReadRemote(h, (uintptr_t)buffer, s.data(), bytes)) return {};
        return s;
    }
}

namespace Stealth
{
    bool EraseRemotePE(HANDLE hTarget, uintptr_t base)
    {
        if (!hTarget || !base) return false;

        IMAGE_DOS_HEADER dos{};
        if (!ReadRemoteT(hTarget, base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE)
            return false;

        IMAGE_NT_HEADERS64 nt{};
        if (!ReadRemoteT(hTarget, base + (uintptr_t)dos.e_lfanew, nt) || nt.Signature != IMAGE_NT_SIGNATURE)
            return false;

        const size_t headerSize = nt.OptionalHeader.SizeOfHeaders;
        if (headerSize == 0 || headerSize > 0x100000) return false;

        std::vector<BYTE> zeros(headerSize, 0);
        DWORD oldProt = 0;
        if (!VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(base), headerSize, PAGE_READWRITE, &oldProt))
            return false;

        const bool wrote = WriteRemote(hTarget, base, zeros.data(), zeros.size());

        DWORD restore = 0;
        VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(base), headerSize, oldProt, &restore);

        if (wrote)
        {
            // Verify first bytes are zero.
            BYTE check[2]{ 0xFF, 0xFF };
            ReadRemote(hTarget, base, check, 2);
            if (check[0] != 0 || check[1] != 0) return false;
            Log::Info("Cloak: erased PE header @ 0x{:X} ({} bytes)", base, headerSize);
        }
        return wrote;
    }

    bool FakeRemotePE(HANDLE hTarget, uintptr_t base, size_t targetHeaderSize)
    {
        if (!hTarget || !base || targetHeaderSize == 0) return false;

        const HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return false;
        const auto* local = reinterpret_cast<const BYTE*>(hNtdll);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(local);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(local + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

        const size_t localHeaderSize = nt->OptionalHeader.SizeOfHeaders;
        if (localHeaderSize == 0 || localHeaderSize > 0x100000) return false;
        const size_t writeSize = (std::min)(targetHeaderSize, static_cast<size_t>(0x100000));
        const size_t copySize = (std::min)(localHeaderSize, writeSize);
        if (copySize < static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64)) return false;

        // Zero-fill the whole header region, overlay ntdll's PE headers at the
        // front, then patch ImageBase so no original header bytes survive even
        // when ntdll's header is shorter than the target's.
        std::vector<BYTE> header(writeSize, 0);
        std::memcpy(header.data(), local, copySize);
        const size_t imageBaseOff = static_cast<size_t>(dos->e_lfanew) +
            offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase);
        if (imageBaseOff + sizeof(ULONG64) > copySize) return false;
        const ULONG64 imageBase = static_cast<ULONG64>(base);
        std::memcpy(header.data() + imageBaseOff, &imageBase, sizeof(imageBase));

        DWORD oldProt = 0;
        if (!VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(base), writeSize, PAGE_READWRITE, &oldProt))
            return false;
        const bool wrote = WriteRemote(hTarget, base, header.data(), header.size());
        DWORD restore = 0;
        VirtualProtectEx(hTarget, reinterpret_cast<LPVOID>(base), writeSize, oldProt, &restore);

        if (!wrote) return false;
        BYTE check[2]{ 0xFF, 0xFF };
        if (!ReadRemote(hTarget, base, check, 2) || check[0] != 'M' || check[1] != 'Z') return false;
        Log::Info("Cloak: faked PE header @ 0x{:X} from ntdll ({} bytes, {} byte header region)",
            base, copySize, writeSize);
        return true;
    }

    size_t RemoteHeaderSize(HANDLE hTarget, uintptr_t base)
    {
        IMAGE_DOS_HEADER dos{};
        if (!ReadRemoteT(hTarget, base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
        IMAGE_NT_HEADERS64 nt{};
        if (!ReadRemoteT(hTarget, base + static_cast<uintptr_t>(dos.e_lfanew), nt) ||
            nt.Signature != IMAGE_NT_SIGNATURE)
            return 0;
        const size_t size = nt.OptionalHeader.SizeOfHeaders;
        return (size > 0 && size <= 0x100000) ? size : 0;
    }

    bool HideThreadFromDebugger(HANDLE hThread)
    {
        if (!hThread) return false;
        static auto pNtSetInformationThread = reinterpret_cast<NtSetInformationThread_t>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread"));
        if (!pNtSetInformationThread) return false;

        // ThreadHideFromDebugger = 0x11
        const NTSTATUS st = pNtSetInformationThread(hThread, (THREADINFOCLASS)0x11, nullptr, 0);
        if (st == 0)
        {
            Log::Info("Cloak: thread hidden from debugger");
            return true;
        }
        Log::Warn("Cloak: NtSetInformationThread(ThreadHideFromDebugger) failed: 0x{:X}", (unsigned)st);
        return false;
    }

    uintptr_t FindRemoteModuleBase(HANDLE hTarget, const std::wstring& moduleName)
    {
        if (!hTarget || moduleName.empty()) return 0;

        PROCESS_BASIC_INFORMATION pbi{};
        ULONG retLen = 0;
        const NTSTATUS st = NtQueryInformationProcess(hTarget, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
        if (st != 0 || !pbi.PebBaseAddress) return 0;

        // PEB (x64): +0x18 = Ldr
        ULONG64 ldr = 0;
        if (!ReadRemoteT(hTarget, (uintptr_t)pbi.PebBaseAddress + 0x18, ldr) || !ldr) return 0;

        // PEB_LDR_DATA: +0x10 = InLoadOrderModuleList (LIST_ENTRY)
        ULONG64 head = ldr + 0x10;
        ULONG64 cur = 0;
        if (!ReadRemoteT(hTarget, (uintptr_t)head, cur) || !cur) return 0;

        const std::wstring want = ToLower(moduleName);
        for (int guard = 0; guard < 4096 && cur != 0 && cur != head; ++guard)
        {
            // LDR_DATA_TABLE_ENTRY (x64): +0x00 InLoadOrderLinks, +0x30 DllBase, +0x58 BaseDllName
            ULONG64 next = 0;
            if (!ReadRemoteT(hTarget, (uintptr_t)cur, next)) break;

            ULONG64 dllBase = 0;
            RemoteUnicodeString64 baseName{};
            ReadRemoteT(hTarget, (uintptr_t)cur + 0x30, dllBase);
            ReadRemoteT(hTarget, (uintptr_t)cur + 0x58, baseName);

            std::wstring name = ToLower(ReadRemoteWideString(hTarget, baseName.Buffer, baseName.Length));
            if (!name.empty() && (name == want || name == ToLower(moduleName)))
                return (uintptr_t)dllBase;

            if (next == cur) break;
            cur = next;
        }
        return 0;
    }

    static bool UnlinkEntryX64(HANDLE hTarget, ULONG64 linkAddr)
    {
        ULONG64 flink = 0, blink = 0;
        if (!ReadRemoteT(hTarget, (uintptr_t)linkAddr, flink)) return false;
        if (!ReadRemoteT(hTarget, (uintptr_t)linkAddr + 8, blink)) return false;
        if (!flink || !blink || flink == linkAddr || blink == linkAddr) return true; // already self-linked

        // prev->Flink = next
        if (!WriteRemoteT(hTarget, (uintptr_t)blink, flink)) return false;
        // next->Blink = prev
        if (!WriteRemoteT(hTarget, (uintptr_t)flink + 8, blink)) return false;
        // self-link removed node
        WriteRemoteT(hTarget, (uintptr_t)linkAddr, (ULONG64)linkAddr);
        WriteRemoteT(hTarget, (uintptr_t)linkAddr + 8, (ULONG64)linkAddr);
        return true;
    }

    bool HideModuleFromPEB(HANDLE hTarget, uintptr_t base)
    {
        if (!hTarget || !base) return false;

        PROCESS_BASIC_INFORMATION pbi{};
        ULONG retLen = 0;
        const NTSTATUS st = NtQueryInformationProcess(hTarget, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
        if (st != 0 || !pbi.PebBaseAddress)
        {
            Log::Warn("Cloak: NtQueryInformationProcess failed for HideModule");
            return false;
        }

        ULONG64 ldr = 0;
        if (!ReadRemoteT(hTarget, (uintptr_t)pbi.PebBaseAddress + 0x18, ldr) || !ldr)
        {
            Log::Warn("Cloak: remote PEB->Ldr is null");
            return false;
        }

        // (list head offset in PEB_LDR_DATA, link offset inside LDR_DATA_TABLE_ENTRY)
        const struct { ULONG64 headOff; ULONG64 linkOff; } lists[] = {
            { 0x10, 0x00 }, // InLoadOrder
            { 0x20, 0x10 }, // InMemoryOrder
            { 0x30, 0x20 }, // InInitializationOrder
        };

        int unlinked = 0;
        for (const auto& list : lists)
        {
            const ULONG64 head = ldr + list.headOff;
            ULONG64 cur = 0;
            if (!ReadRemoteT(hTarget, (uintptr_t)head, cur) || !cur) continue;

            for (int guard = 0; guard < 4096 && cur != 0 && cur != head; ++guard)
            {
                ULONG64 next = 0;
                if (!ReadRemoteT(hTarget, (uintptr_t)cur, next)) break;

                const ULONG64 entry = cur - list.linkOff;
                ULONG64 dllBase = 0;
                if (ReadRemoteT(hTarget, (uintptr_t)entry + 0x30, dllBase) && (uintptr_t)dllBase == base)
                {
                    if (UnlinkEntryX64(hTarget, cur))
                    {
                        // Blank name lengths (FullDllName +0x48, BaseDllName +0x58) to defeat name lookups.
                        const ULONG zero = 0;
                        WriteRemote(hTarget, (uintptr_t)entry + 0x48, &zero, sizeof(zero)); // Length/MaxLength
                        WriteRemote(hTarget, (uintptr_t)entry + 0x58, &zero, sizeof(zero));
                        ++unlinked;
                    }
                }
                if (next == cur) break;
                cur = next;
            }
        }

        if (unlinked == 0)
        {
            Log::Warn("Cloak: module 0x{:X} not found in PEB loader lists (may be manual-mapped)", base);
            return false;
        }

        Log::Info("Cloak: unlinked module 0x{:X} from {} PEB list link(s)", base, unlinked);
        return true;
    }

    void ApplyPostInjectionCloak(HANDLE hTarget, HANDLE hThread, uintptr_t moduleBase,
                                 const CloakOptions& cloak, bool isManualMap)
    {
        if (cloak.HideThread && hThread)
            HideThreadFromDebugger(hThread);

        if (isManualMap)
        {
            // Manual map already handles header erase/section clear in its own path;
            // module is not in PEB so HideModule is not applicable.
            return;
        }

        if (!moduleBase) return;

        // Read the target's header size before any erase/fake can clobber it.
        const size_t headerSize = RemoteHeaderSize(hTarget, moduleBase);
        if (cloak.HideModule)
            HideModuleFromPEB(hTarget, moduleBase);

        if (cloak.FakePE)
        {
            if (!FakeRemotePE(hTarget, moduleBase, headerSize))
            {
                Log::Warn("Cloak: FakePE failed");
                if (cloak.ErasePE) EraseRemotePE(hTarget, moduleBase);
            }
        }
        else if (cloak.ErasePE)
        {
            EraseRemotePE(hTarget, moduleBase);
        }
    }
}
