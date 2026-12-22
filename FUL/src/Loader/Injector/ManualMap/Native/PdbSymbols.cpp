#define NOMINMAX
#include "PdbSymbols.h"
#include "../../../../Utils/Utils.h"

#include <winhttp.h>
#include <winternl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstring>
#include <format>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#pragma comment(lib, "winhttp.lib")

// Minimal MSF/PDB public-symbol reader adapted from YAIL's symbol resolution.
// Only the RSDS identity of the locally loaded ntdll is used to fetch the
// matching PDB from the Microsoft symbol server; no hard-coded PDB identity.
namespace NativeSymbols
{
	namespace
	{
		constexpr std::string_view kMsfMagic{ "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0", 32 };
		constexpr uint32_t kMissingStream = std::numeric_limits<uint32_t>::max();
		constexpr uint16_t kMissingStreamIndex = std::numeric_limits<uint16_t>::max();
		constexpr uint16_t kSPub32 = 0x110E;
		constexpr uint32_t kDbiStreamIndex = 3;

		class Handle
		{
		public:
			explicit Handle(HINTERNET h) : m_h(h) {}
			~Handle() { if (m_h) WinHttpCloseHandle(m_h); }
			Handle(const Handle&) = delete;
			Handle& operator=(const Handle&) = delete;
			HINTERNET get() const { return m_h; }
		private:
			HINTERNET m_h;
		};

		template<typename T>
		std::optional<T> ReadValue(std::span<const uint8_t> data, size_t offset)
		{
			if (offset > data.size() || data.size() - offset < sizeof(T)) return std::nullopt;
			T value{};
			std::memcpy(&value, data.data() + offset, sizeof(value));
			return value;
		}

		struct ImageSection
		{
			uint32_t rva;
			uint32_t size;
		};

		struct PdbIdentity
		{
			uint32_t guid1;
			uint16_t guid2;
			uint16_t guid3;
			std::array<uint8_t, 8> guid4;
			uint32_t age;
			std::string fileName;
		};

		struct MsfStream
		{
			uint32_t size = 0;
			std::vector<uint32_t> blocks;
		};

		class MsfFile
		{
		public:
			static std::optional<MsfFile> Parse(std::span<const uint8_t> data)
			{
				if (data.size() < 56 ||
					std::string_view{ reinterpret_cast<const char*>(data.data()), kMsfMagic.size() } != kMsfMagic)
					return std::nullopt;

				const auto blockSize = ReadValue<uint32_t>(data, 32);
				const auto blockCount = ReadValue<uint32_t>(data, 40);
				const auto directorySize = ReadValue<uint32_t>(data, 44);
				const auto blockMapBlock = ReadValue<uint32_t>(data, 52);
				if (!blockSize || !blockCount || !directorySize || !blockMapBlock ||
					*blockSize < 512 || *blockSize > (1U << 20) || *blockCount == 0)
					return std::nullopt;

				const uint64_t fileSize = static_cast<uint64_t>(*blockSize) * *blockCount;
				if (fileSize > data.size()) return std::nullopt;

				const size_t directoryBlockCount =
					(*directorySize + static_cast<size_t>(*blockSize) - 1) / *blockSize;
				if (directoryBlockCount > std::numeric_limits<size_t>::max() / sizeof(uint32_t)) return std::nullopt;

				const size_t blockMapOffset = static_cast<size_t>(*blockMapBlock) * *blockSize;
				const size_t blockMapSize = directoryBlockCount * sizeof(uint32_t);
				if (blockMapOffset > data.size() || blockMapSize > data.size() - blockMapOffset) return std::nullopt;

				std::vector<uint8_t> directory;
				directory.reserve(*directorySize);
				for (size_t i = 0; i < directoryBlockCount; ++i)
				{
					const auto directoryBlock = ReadValue<uint32_t>(data, blockMapOffset + i * 4);
					if (!directoryBlock || *directoryBlock >= *blockCount) return std::nullopt;

					const size_t sourceOffset = static_cast<size_t>(*directoryBlock) * *blockSize;
					const size_t remaining = *directorySize - directory.size();
					const size_t bytesToCopy = (std::min)(static_cast<size_t>(*blockSize), remaining);
					if (sourceOffset > data.size() || bytesToCopy > data.size() - sourceOffset) return std::nullopt;
					directory.insert(directory.end(), data.begin() + sourceOffset,
						data.begin() + sourceOffset + bytesToCopy);
				}

				const std::span<const uint8_t> directoryData{ directory };
				const auto streamCount = ReadValue<uint32_t>(directoryData, 0);
				if (!streamCount || *streamCount > (directory.size() - sizeof(uint32_t)) / sizeof(uint32_t))
					return std::nullopt;

				size_t cursor = sizeof(uint32_t);
				std::vector<MsfStream> streams;
				streams.reserve(*streamCount);
				for (uint32_t i = 0; i < *streamCount; ++i, cursor += sizeof(uint32_t))
				{
					const auto streamSize = ReadValue<uint32_t>(directoryData, cursor);
					if (!streamSize) return std::nullopt;
					streams.push_back({ *streamSize, {} });
				}

				for (auto& stream : streams)
				{
					if (stream.size == kMissingStream) continue;
					const size_t streamBlockCount = (stream.size + static_cast<size_t>(*blockSize) - 1) / *blockSize;
					if (streamBlockCount > (directoryData.size() - cursor) / sizeof(uint32_t)) return std::nullopt;

					stream.blocks.reserve(streamBlockCount);
					for (size_t i = 0; i < streamBlockCount; ++i, cursor += sizeof(uint32_t))
					{
						const auto block = ReadValue<uint32_t>(directoryData, cursor);
						if (!block || *block >= *blockCount) return std::nullopt;
						stream.blocks.push_back(*block);
					}
				}
				return MsfFile{ data, *blockSize, std::move(streams) };
			}

			std::optional<std::vector<uint8_t>> ReadStream(uint32_t index) const
			{
				if (index >= m_streams.size() || m_streams[index].size == kMissingStream) return std::nullopt;

				const auto& stream = m_streams[index];
				std::vector<uint8_t> result;
				result.reserve(stream.size);
				for (const uint32_t block : stream.blocks)
				{
					const size_t sourceOffset = static_cast<size_t>(block) * m_blockSize;
					const size_t remaining = stream.size - result.size();
					const size_t bytesToCopy = (std::min)(static_cast<size_t>(m_blockSize), remaining);
					if (sourceOffset > m_data.size() || bytesToCopy > m_data.size() - sourceOffset) return std::nullopt;
					result.insert(result.end(), m_data.begin() + sourceOffset,
						m_data.begin() + sourceOffset + bytesToCopy);
				}
				return result;
			}

		private:
			MsfFile(std::span<const uint8_t> data, uint32_t blockSize, std::vector<MsfStream> streams)
				: m_data(data), m_blockSize(blockSize), m_streams(std::move(streams)) {}

			std::span<const uint8_t> m_data;
			uint32_t m_blockSize;
			std::vector<MsfStream> m_streams;
		};

		bool IsSafePdbFileName(std::string_view name)
		{
			if (name.empty()) return false;
			for (const unsigned char c : name)
			{
				if (!std::isalnum(c) && c != '.' && c != '_' && c != '-') return false;
			}
			return true;
		}

		std::optional<PdbIdentity> ParsePdbIdentity(std::span<const uint8_t> codeView)
		{
			constexpr std::array<uint8_t, 4> kRsds{ 'R', 'S', 'D', 'S' };
			constexpr size_t kFileNameOffset = 24;
			if (codeView.size() <= kFileNameOffset || !std::equal(kRsds.begin(), kRsds.end(), codeView.begin()))
				return std::nullopt;

			const auto guid1 = ReadValue<uint32_t>(codeView, 4);
			const auto guid2 = ReadValue<uint16_t>(codeView, 8);
			const auto guid3 = ReadValue<uint16_t>(codeView, 10);
			const auto age = ReadValue<uint32_t>(codeView, 20);
			if (!guid1 || !guid2 || !guid3 || !age) return std::nullopt;

			const char* nameBegin = reinterpret_cast<const char*>(codeView.data() + kFileNameOffset);
			const char* nameEnd = reinterpret_cast<const char*>(codeView.data() + codeView.size());
			const char* nul = std::find(nameBegin, nameEnd, '\0');
			if (nul == nameEnd) return std::nullopt;

			const std::string_view path{ nameBegin, nul };
			const size_t sep = path.find_last_of("\\/");
			const std::string fileName{ path.substr(sep == std::string_view::npos ? 0 : sep + 1) };
			if (!IsSafePdbFileName(fileName)) return std::nullopt;

			PdbIdentity id{ *guid1, *guid2, *guid3, {}, *age, fileName };
			std::copy_n(codeView.begin() + 12, id.guid4.size(), id.guid4.begin());
			return id;
		}

		std::string SymbolStoreKey(const PdbIdentity& id)
		{
			return std::format("{:08X}{:04X}{:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:X}",
				id.guid1, id.guid2, id.guid3,
				id.guid4[0], id.guid4[1], id.guid4[2], id.guid4[3],
				id.guid4[4], id.guid4[5], id.guid4[6], id.guid4[7], id.age);
		}

		std::optional<std::vector<uint8_t>> DownloadPdb(const std::string& fileName, const std::string& key)
		{
			const std::wstring wFile(fileName.begin(), fileName.end());
			const std::wstring wKey(key.begin(), key.end());
			const std::wstring path = L"/download/symbols/" + wFile + L"/" + wKey + L"/" + wFile;

			Handle session{ WinHttpOpen(L"FULAstral", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
				WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0) };
			if (!session.get()) return std::nullopt;

			DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
			if (!WinHttpSetTimeouts(session.get(), 5000, 5000, 15000, 30000) ||
				!WinHttpSetOption(session.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy)))
				return std::nullopt;

			Handle connection{ WinHttpConnect(session.get(), L"msdl.microsoft.com", INTERNET_DEFAULT_HTTPS_PORT, 0) };
			if (!connection.get()) return std::nullopt;

			Handle request{ WinHttpOpenRequest(connection.get(), L"GET", path.c_str(), nullptr,
				WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) };
			if (!request.get()) return std::nullopt;

			if (!WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0,
					WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
				!WinHttpReceiveResponse(request.get(), nullptr))
				return std::nullopt;

			DWORD status = 0;
			DWORD statusSize = sizeof(status);
			if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
					WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) ||
				status != HTTP_STATUS_OK)
				return std::nullopt;

			std::vector<uint8_t> result;
			for (;;)
			{
				DWORD available = 0;
				if (!WinHttpQueryDataAvailable(request.get(), &available)) return std::nullopt;
				if (available == 0) break;
				if (available > std::numeric_limits<size_t>::max() - result.size()) return std::nullopt;

				const size_t offset = result.size();
				result.resize(offset + available);
				DWORD read = 0;
				if (!WinHttpReadData(request.get(), result.data() + offset, available, &read) || read == 0)
					return std::nullopt;
				result.resize(offset + read);
			}
			return result;
		}

		std::string_view UndecorateSymbol(std::string_view name)
		{
			size_t first = 0;
			if (name.starts_with('_') || name.starts_with('@')) first = 1;
			const size_t suffix = name.find('@', first);
			return name.substr(first, suffix == std::string_view::npos ? suffix : suffix - first);
		}

		std::optional<uint32_t> SymbolRva(std::span<const ImageSection> sections, uint16_t segment, uint32_t offset)
		{
			if (segment == 0 || segment > sections.size()) return std::nullopt;
			const auto& section = sections[segment - 1];
			if (offset >= section.size || offset > std::numeric_limits<uint32_t>::max() - section.rva)
				return std::nullopt;
			return section.rva + offset;
		}

		std::optional<uint32_t> FindTlsDataRva(std::span<const uint8_t> pdbData,
			std::span<const ImageSection> sections)
		{
			const auto msf = MsfFile::Parse(pdbData);
			if (!msf) return std::nullopt;

			const auto dbi = msf->ReadStream(kDbiStreamIndex);
			if (!dbi || dbi->size() < 64) return std::nullopt;

			const auto symbolStreamIndex = ReadValue<uint16_t>(*dbi, 20);
			if (!symbolStreamIndex || *symbolStreamIndex == kMissingStreamIndex) return std::nullopt;

			const auto symbols = msf->ReadStream(*symbolStreamIndex);
			if (!symbols) return std::nullopt;

			const std::span<const uint8_t> data{ *symbols };
			size_t cursor = 0;
			while (cursor + 4 <= data.size())
			{
				const auto recordSize = ReadValue<uint16_t>(data, cursor);
				const auto recordType = ReadValue<uint16_t>(data, cursor + 2);
				if (!recordSize || !recordType || *recordSize < 2) return std::nullopt;

				const size_t totalSize = sizeof(uint16_t) + *recordSize;
				if (totalSize > data.size() - cursor) return std::nullopt;

				if (*recordType == kSPub32 && totalSize >= 15)
				{
					const auto offset = ReadValue<uint32_t>(data, cursor + 8);
					const auto segment = ReadValue<uint16_t>(data, cursor + 12);
					const char* nameBegin = reinterpret_cast<const char*>(data.data() + cursor + 14);
					const char* recordEnd = reinterpret_cast<const char*>(data.data() + cursor + totalSize);
					const char* nameEnd = std::find(nameBegin, recordEnd, '\0');
					if (offset && segment && nameEnd != recordEnd &&
						UndecorateSymbol({ nameBegin, nameEnd }) == "LdrpHandleTlsData")
					{
						return SymbolRva(sections, *segment, *offset);
					}
				}
				cursor += totalSize;
			}
			return std::nullopt;
		}

		uintptr_t Resolve()
		{
			const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
			if (!ntdll)
			{
				Log::Warn("StaticTLS: ntdll.dll not found");
				return 0;
			}
			const auto* base = reinterpret_cast<const uint8_t*>(ntdll);
			const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
			if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0)
			{
				Log::Warn("StaticTLS: invalid local ntdll DOS header");
				return 0;
			}
			const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
			if (nt->Signature != IMAGE_NT_SIGNATURE ||
				nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
			{
				Log::Warn("StaticTLS: invalid local ntdll NT header");
				return 0;
			}

			const size_t imageSize = nt->OptionalHeader.SizeOfImage;
			const auto& debugDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
			if (!debugDir.Size || debugDir.VirtualAddress >= imageSize ||
				debugDir.Size > imageSize - debugDir.VirtualAddress)
			{
				Log::Warn("StaticTLS: local ntdll has no debug directory");
				return 0;
			}

			std::optional<PdbIdentity> identity;
			const auto* debugEntries = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(base + debugDir.VirtualAddress);
			const size_t count = debugDir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
			for (size_t i = 0; i < count; ++i)
			{
				const auto& d = debugEntries[i];
				if (d.Type != IMAGE_DEBUG_TYPE_CODEVIEW || !d.SizeOfData ||
					d.AddressOfRawData >= imageSize || d.SizeOfData > imageSize - d.AddressOfRawData)
					continue;
				identity = ParsePdbIdentity({ base + d.AddressOfRawData, static_cast<size_t>(d.SizeOfData) });
				if (identity) break;
			}
			if (!identity)
			{
				Log::Warn("StaticTLS: could not read ntdll's RSDS PDB identity");
				return 0;
			}

			std::vector<ImageSection> sections;
			sections.reserve(nt->FileHeader.NumberOfSections);
			const auto* section = IMAGE_FIRST_SECTION(nt);
			for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
			{
				sections.push_back({ section->VirtualAddress,
					(std::max)(section->Misc.VirtualSize, section->SizeOfRawData) });
			}

			Log::Info("StaticTLS: fetching ntdll PDB {} / {}...", identity->fileName, SymbolStoreKey(*identity));
			const auto pdb = DownloadPdb(identity->fileName, SymbolStoreKey(*identity));
			if (!pdb)
			{
				Log::Warn("StaticTLS: symbol download failed (is internet access available?)");
				return 0;
			}

			const auto rva = FindTlsDataRva(*pdb, sections);
			if (!rva)
			{
				Log::Warn("StaticTLS: LdrpHandleTlsData not found in PDB");
				return 0;
			}
			const uintptr_t address = reinterpret_cast<uintptr_t>(ntdll) + *rva;
			Log::Info("StaticTLS: ntdll!LdrpHandleTlsData @ {:p}", reinterpret_cast<void*>(address));
			return address;
		}
	}

	uintptr_t ResolveLdrpHandleTlsData()
	{
		// Cached once per process: opt-in callers never trigger it if disabled.
		static const uintptr_t cached = Resolve();
		return cached;
	}
}
