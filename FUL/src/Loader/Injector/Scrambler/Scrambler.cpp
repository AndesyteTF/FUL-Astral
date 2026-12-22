#include "Scrambler.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace
{
    struct Rng
    {
        uint64_t s;
        Rng() : s((static_cast<uint64_t>(GetTickCount64()) << 32) ^
                  (static_cast<uint64_t>(GetCurrentProcessId()) << 16) ^
                  static_cast<uint64_t>(GetTickCount())) { s |= 1; }
        uint64_t Next()
        {
            uint64_t x = s;
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            s = x;
            return x * 0x2545F4914F6CDD1DULL;
        }
        uint8_t Byte() { return static_cast<uint8_t>(Next() >> 24); }
        size_t Range(size_t n) { return n ? static_cast<size_t>(Next() % n) : 0; }
    };

    constexpr size_t kDirEntries = 16;
    constexpr DWORD kImportDir = 1;
    constexpr DWORD kSecurityDir = 4;
    constexpr DWORD kDebugDir = 6;

    uint32_t Rd32(const Binary& b, size_t off)
    {
        uint32_t v = 0;
        if (off + 4 <= b.size()) std::memcpy(&v, b.data() + off, 4);
        return v;
    }
    void Wr32(Binary& b, size_t off, uint32_t v)
    {
        if (off + 4 <= b.size()) std::memcpy(b.data() + off, &v, 4);
    }

    bool ValidateImage(const Binary& b)
    {
        if (b.size() < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) return false;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(b.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew < 0x40) return false;
        const size_t peOff = static_cast<size_t>(dos->e_lfanew);
        if (peOff + sizeof(IMAGE_NT_HEADERS64) > b.size()) return false;

        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(b.data() + peOff);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) return false;
        if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96) return false;

        const size_t optOff = peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
        const size_t secOff = optOff + nt->FileHeader.SizeOfOptionalHeader;
        const size_t secEnd = secOff + nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
        if (secEnd > b.size() || secEnd > nt->OptionalHeader.SizeOfHeaders) return false;
        if (nt->OptionalHeader.SizeOfHeaders > b.size()) return false;
        if (nt->OptionalHeader.NumberOfRvaAndSizes > kDirEntries) return false;

        // All raw section data must lie inside the file.
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const auto* s = reinterpret_cast<const IMAGE_SECTION_HEADER*>(b.data() + secOff) + i;
            if (s->SizeOfRawData == 0) continue;
            const uint64_t end = static_cast<uint64_t>(s->PointerToRawData) + s->SizeOfRawData;
            if (end > b.size()) return false;
        }
        return true;
    }

    size_t DataDirOff(const Binary& b, size_t optOff, DWORD index)
    {
        const auto* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(b.data() + optOff);
        if (index >= opt->NumberOfRvaAndSizes) return 0;
        return optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + index * sizeof(IMAGE_DATA_DIRECTORY);
    }

    size_t RvaToFile(const Binary& b, size_t secOff, WORD numSections, uint32_t rva, uint32_t sizeOfHeaders)
    {
        if (rva < sizeOfHeaders) return rva;
        const auto* sec = reinterpret_cast<const IMAGE_SECTION_HEADER*>(b.data() + secOff);
        for (WORD i = 0; i < numSections; ++i)
        {
            const uint32_t va = sec[i].VirtualAddress;
            const uint32_t span = (std::max)(sec[i].SizeOfRawData, sec[i].Misc.VirtualSize);
            if (rva >= va && rva < va + span)
                return static_cast<size_t>(sec[i].PointerToRawData + (rva - va));
        }
        return 0;
    }
}

bool Scrambler::Scramble(Binary& image)
{
    Binary out = image;
    if (!ValidateImage(out))
    {
        Log::Warn("Scrambler: invalid PE image, skipping scramble");
        return false;
    }

    Rng rng;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(out.data());
    const size_t peOff = static_cast<size_t>(dos->e_lfanew);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out.data() + peOff);
    const size_t optOff = peOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    const size_t secOff = optOff + nt->FileHeader.SizeOfOptionalHeader;
    const WORD numSections = nt->FileHeader.NumberOfSections;
    auto* sections = reinterpret_cast<IMAGE_SECTION_HEADER*>(out.data() + secOff);

    // 1) Clear DOS stub + randomize the Rich header region (preserve e_magic and e_lfanew).
    if (peOff > 0x40)
    {
        std::fill(out.begin() + 0x02, out.begin() + 0x3C, 0);
        for (size_t i = 0x40; i < peOff; ++i) out[i] = rng.Byte();
    }

    // 2) Strip the certificate table (file-offset based, so padding shifts
    // would invalidate it) and the debug directory (CodeView PDB path etc.).
    const size_t securityDir = DataDirOff(out, optOff, kSecurityDir);
    if (securityDir)
    {
        Wr32(out, securityDir, 0);
        Wr32(out, securityDir + 4, 0);
    }
    const size_t debugDir = DataDirOff(out, optOff, kDebugDir);
    if (debugDir)
    {
        const DWORD rva = nt->OptionalHeader.DataDirectory[kDebugDir].VirtualAddress;
        const DWORD size = nt->OptionalHeader.DataDirectory[kDebugDir].Size;
        if (rva && size)
        {
            const size_t off = RvaToFile(out, secOff, numSections, rva, nt->OptionalHeader.SizeOfHeaders);
            const size_t end = (std::min)(off + size, out.size());
            if (off && off < end) std::fill(out.begin() + off, out.begin() + end, 0);
        }
        Wr32(out, debugDir, 0);
        Wr32(out, debugDir + 4, 0);
    }

    // 3) Randomize linker version, build timestamp, checksum.
    out[optOff + 2] = rng.Byte(); // MajorLinkerVersion
    out[optOff + 3] = rng.Byte(); // MinorLinkerVersion
    nt->FileHeader.TimeDateStamp = static_cast<DWORD>(rng.Next());
    nt->OptionalHeader.CheckSum = static_cast<DWORD>(rng.Next());

    // 4) Rename sections to benign-looking decoy names.
    static const char* kDecoyNames[] = {
        ".xdta", ".xrsrc", ".codex", ".bssq", ".rdatx", ".data9",
        ".idata2", ".reloc2", ".edata1", ".tlsx", ".gfids", ".didat", ".text9"
    };
    for (WORD i = 0; i < numSections; ++i)
    {
        std::memset(sections[i].Name, 0, sizeof(sections[i].Name));
        const char* name = kDecoyNames[i % (sizeof(kDecoyNames) / sizeof(kDecoyNames[0]))];
        const size_t len = (std::min)(strlen(name), sizeof(sections[i].Name));
        std::memcpy(sections[i].Name, name, len);
    }

    // 5) Drop code/data type hints and discardable/not-cached flags.
    for (WORD i = 0; i < numSections; ++i)
    {
        sections[i].Characteristics &= ~(0x00000020u | 0x00000040u | 0x00000080u);
        sections[i].Characteristics &= ~(0x02000000u | 0x04000000u);
    }

    // 6) Insert FileAlignment-sized padding before raw section data and fix up pointers.
    // Adjust the header in place first (it lives before all raw section data),
    // then rebuild the image once so section pointers never dangle across inserts.
    DWORD fileAlign = nt->OptionalHeader.FileAlignment;
    if (fileAlign == 0 || (fileAlign & (fileAlign - 1)) != 0 || fileAlign > 0x10000) fileAlign = 0x200;
    struct Shift { uint32_t ptr; uint32_t pad; };
    std::vector<Shift> shifts;
    for (WORD i = 0; i < numSections; ++i)
    {
        if (sections[i].SizeOfRawData == 0 || sections[i].PointerToRawData == 0) continue;
        shifts.push_back({ sections[i].PointerToRawData, fileAlign * (1u + static_cast<uint32_t>(rng.Range(2))) });
    }
    std::sort(shifts.begin(), shifts.end(), [](const Shift& a, const Shift& b) { return a.ptr > b.ptr; });
    std::vector<Shift> inserts;
    for (const auto& sh : shifts)
    {
        if (sh.ptr > out.size()) continue;
        for (WORD i = 0; i < numSections; ++i)
        {
            if (sections[i].PointerToRawData != 0 && sections[i].PointerToRawData >= sh.ptr)
                sections[i].PointerToRawData += sh.pad;
        }
        inserts.push_back(sh);
    }
    if (!inserts.empty())
    {
        std::sort(inserts.begin(), inserts.end(), [](const Shift& a, const Shift& b) { return a.ptr < b.ptr; });
        size_t totalPad = 0;
        for (const auto& sh : inserts) totalPad += sh.pad;
        Binary padded;
        padded.reserve(out.size() + totalPad);
        size_t pos = 0;
        for (const auto& sh : inserts)
        {
            padded.insert(padded.end(), out.begin() + pos, out.begin() + sh.ptr);
            padded.insert(padded.end(), sh.pad, 0);
            pos = sh.ptr;
        }
        padded.insert(padded.end(), out.begin() + pos, out.end());
        out = std::move(padded);
    }

    // Refresh pointers after the vector was rebuilt.
    dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(out.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out.data() + peOff);
    sections = reinterpret_cast<IMAGE_SECTION_HEADER*>(out.data() + secOff);

    // 7) Shuffle import descriptor order (first descriptor stays fixed).
    const DWORD importRva = nt->OptionalHeader.NumberOfRvaAndSizes > kImportDir
        ? nt->OptionalHeader.DataDirectory[kImportDir].VirtualAddress : 0;
    if (importRva)
    {
        const size_t off = RvaToFile(out, secOff, numSections, importRva, nt->OptionalHeader.SizeOfHeaders);
        constexpr size_t kDescSize = sizeof(IMAGE_IMPORT_DESCRIPTOR);
        size_t count = 0;
        while (off && off + (count + 1) * kDescSize <= out.size())
        {
            const auto* d = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(out.data() + off + count * kDescSize);
            if (d->Name == 0 && d->FirstThunk == 0) break;
            ++count;
            if (count > 128) break;
        }
        for (size_t i = count; i > 1; --i)
        {
            const size_t j = 1 + rng.Range(i - 1);
            uint8_t tmp[kDescSize];
            uint8_t* a = out.data() + off + (i - 1) * kDescSize;
            uint8_t* b = out.data() + off + j * kDescSize;
            std::memcpy(tmp, a, kDescSize);
            std::memcpy(a, b, kDescSize);
            std::memcpy(b, tmp, kDescSize);
        }
    }

    // 8) Mutate executable-section padding tail (between VirtualSize and SizeOfRawData).
    for (WORD i = 0; i < numSections; ++i)
    {
        if ((sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        const size_t raw = sections[i].SizeOfRawData;
        const size_t vsize = (std::min)(static_cast<size_t>(sections[i].Misc.VirtualSize), raw);
        const size_t ptr = sections[i].PointerToRawData;
        if (ptr + raw > out.size() || raw <= vsize) continue;
        static const uint8_t kFill[3] = { 0x90, 0x66, 0x0F };
        for (size_t k = ptr + vsize; k < ptr + raw; ++k)
        {
            if (out[k] == 0x90 || out[k] == 0x00 || out[k] == 0xCC)
                out[k] = kFill[rng.Range(3)];
        }
    }

    if (!ValidateImage(out))
    {
        Log::Warn("Scrambler: mutation produced an invalid PE, aborting scramble");
        return false;
    }

    image = std::move(out);
    Log::Info("Scrambler: PE mutated ({} bytes, {} sections)", image.size(), numSections);
    return true;
}
