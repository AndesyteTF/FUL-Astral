#include "Zip.h"

#include <stdexcept>
#include <miniz/miniz.h>
#include <algorithm>
#include <cctype>

static std::string ToLowerAscii(std::string s)
{
	std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
	return s;
}

static std::string BaseName(const std::string& path)
{
	const size_t pos = path.find_last_of("/\\");
	return pos == std::string::npos ? path : path.substr(pos + 1);
}

bool FindBySuffix(mz_zip_archive& archive, LPCSTR suffix, mz_uint& outIndex)
{
	mz_zip_archive_file_stat fileStat;
	for (mz_uint i = 0; i < archive.m_total_files; i++)
	{
		// Retrieve file info
		if (!mz_zip_reader_file_stat(&archive, i, &fileStat))
		{
			continue;
		}

		// Check file suffix
		const auto curFile = std::string(fileStat.m_filename);
		if (curFile.ends_with(suffix))
		{
			Log::Debug("[Zip] Found file '{}'", curFile);
			outIndex = i;
			return true;
		}
	}

	return false;
}

static bool FindByDllName(mz_zip_archive& archive, const std::string& dllName, mz_uint& outIndex)
{
	if (dllName.empty()) return false;
	const std::string want = ToLowerAscii(dllName);
	mz_zip_archive_file_stat fileStat;
	for (mz_uint i = 0; i < archive.m_total_files; i++)
	{
		if (!mz_zip_reader_file_stat(&archive, i, &fileStat)) continue;
		const std::string name = fileStat.m_filename;
		const std::string base = ToLowerAscii(BaseName(name));
		if (base == want)
		{
			Log::Debug("[Zip] Found requested DLL '{}'", name);
			outIndex = i;
			return true;
		}
	}
	// Fallback: partial contains match (helps when zip nests folders oddly)
	for (mz_uint i = 0; i < archive.m_total_files; i++)
	{
		if (!mz_zip_reader_file_stat(&archive, i, &fileStat)) continue;
		const std::string base = ToLowerAscii(BaseName(fileStat.m_filename));
		if (base.find(want) != std::string::npos && base.ends_with(".dll"))
		{
			Log::Debug("[Zip] Found DLL by partial match '{}'", fileStat.m_filename);
			outIndex = i;
			return true;
		}
	}
	return false;
}

static Binary ExtractIndex(mz_zip_archive& zipArchive, mz_uint fileIndex, size_t originalSize)
{
	size_t bufferSize = 0;
	BYTE* buffer = static_cast<BYTE*>(mz_zip_reader_extract_to_heap(&zipArchive, fileIndex, &bufferSize, 0));
	if (!buffer)
	{
		mz_zip_reader_end(&zipArchive);
		throw std::runtime_error("Failed to extract file from ZIP");
	}
	mz_zip_reader_end(&zipArchive);
	Log::Debug("[Zip] Extracted {:d} -> {:d} bytes", originalSize, bufferSize);
	return { buffer, buffer + bufferSize };
}

Binary Zip::UnpackFile(const Binary& file)
{
	return UnpackFile(file, {});
}

Binary Zip::UnpackFile(const Binary& file, const std::string& dllName)
{
	mz_zip_archive zipArchive{};

	// Init zip reader
	if (!mz_zip_reader_init_mem(&zipArchive, file.data(), file.size(), 0))
	{
		throw std::runtime_error("Failed to initialize zip reader");
	}

	// Find the dll file (prefer named DLL when provided).
	mz_uint fileIndex = 0;
	bool found = false;
	if (!dllName.empty())
	{
		found = FindByDllName(zipArchive, dllName, fileIndex);
		if (!found)
		{
			Log::Warn("[Zip] Requested DLL '{}' not found by name, falling back to first .dll", dllName);
		}
	}
	if (!found)
	{
		found = FindBySuffix(zipArchive, ".dll", fileIndex);
	}
	if (!found)
	{
		mz_zip_reader_end(&zipArchive);
		throw std::runtime_error("Dll file not found in archive");
	}

	return ExtractIndex(zipArchive, fileIndex, file.size());
}
