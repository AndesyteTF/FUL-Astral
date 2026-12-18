#include "Music.h"
#include "../../Utils/Log.h"
#include "../../Utils/Utils.h"
#include "../../../resource.h"

#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <system_error>
#include <vector>

#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")

// Loader soundtrack: plays .mp3 files from %LOCALAPPDATA%/FULAstralLoader/Music
// when present (custom music support). Falls back to the bundled music.mp3
// extracted to %TEMP%\AstralMod. The track loops until the process exits.
namespace
{
	constexpr wchar_t kAlias[] = L"AstralMod_music";

	bool g_ready = false;
	bool g_open = false;
	bool g_playing = false;

	// -silent: playback is suppressed but loop state stays coherent.
	bool g_muted = false;

	// True while the loop should be kept alive by Update().
	bool g_keepLoop = false;

	std::wstring g_currentPath;
	std::vector<std::wstring> g_shuffleQueue;
	std::mt19937 g_rng((unsigned)std::random_device{}());

	std::wstring TempMusicPath()
	{
		WCHAR tempPath[MAX_PATH];
		if (GetTempPathW(MAX_PATH, tempPath) == 0) { return {}; }
		return std::wstring(tempPath) + L"AstralMod\\music.mp3";
	}

	MCIERROR Mc(const std::wstring& cmd)
	{
		const MCIERROR err = mciSendStringW(cmd.c_str(), nullptr, 0, nullptr);
		if (err != 0)
		{
			wchar_t buf[256] = {};
			mciGetErrorStringW(err, buf, _countof(buf));
			Log::Warn(L"Music: '{}' failed (0x{:X}): {}", cmd, err, std::wstring(buf));
		}
		return err;
	}

	std::wstring Mode()
	{
		wchar_t buf[64] = {};
		mciSendStringW((std::wstring(L"status ") + kAlias + L" mode").c_str(), buf, _countof(buf), nullptr);
		return buf;
	}

	bool ExtractBundledTrack()
	{
		const std::wstring path = TempMusicPath();
		if (path.empty()) { return false; }

		const std::filesystem::path dir = std::filesystem::path(path).parent_path();
		std::error_code ec;
		std::filesystem::create_directories(dir, ec);

		Binary data;
		try { data = Utils::GetBinaryResource(IDR_MUSIC_MAIN); }
		catch (const std::exception& ex)
		{
			const std::wstring what(ex.what(), ex.what() + std::strlen(ex.what()));
			Log::Error(L"Music: failed to load bundled music.mp3: {}", what);
			return false;
		}
		if (data.empty())
		{
			Log::Error("Music: bundled music.mp3 is empty");
			return false;
		}

		if (!Utils::WriteBinaryFile(path, data))
		{
			Log::Error(L"Music: failed to write '{}'", path);
			return false;
		}

		Log::Info(L"Music: extracted '{}' ({} bytes)", path, data.size());
		return true;
	}

	std::vector<std::wstring> GetCustomMusicFiles()
	{
		std::vector<std::wstring> out;
		const std::filesystem::path dir = Utils::GetMusicDir();
		std::error_code ec;
		std::filesystem::create_directories(dir, ec);
		if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) { return out; }

		for (const auto& entry : std::filesystem::directory_iterator(dir, ec))
		{
			if (ec) break;
			if (!entry.is_regular_file(ec)) continue;
			const auto ext = entry.path().extension().wstring();
			if (_wcsicmp(ext.c_str(), L".mp3") == 0)
			{
				out.push_back(entry.path().wstring());
			}
		}
		std::sort(out.begin(), out.end());
		return out;
	}

	void RefillShuffleQueue(const std::vector<std::wstring>& tracks, const std::wstring& avoid)
	{
		g_shuffleQueue = tracks;
		std::shuffle(g_shuffleQueue.begin(), g_shuffleQueue.end(), g_rng);
		// Avoid immediate repeat across reshuffles when possible.
		if (g_shuffleQueue.size() > 1 && !avoid.empty() && _wcsicmp(g_shuffleQueue.front().c_str(), avoid.c_str()) == 0)
		{
			std::swap(g_shuffleQueue.front(), g_shuffleQueue.back());
		}
	}

	std::wstring PickMusicPath(bool advanceShuffle = false)
	{
		const auto custom = GetCustomMusicFiles();
		if (!custom.empty())
		{
			// If a single track, just play it.
			if (custom.size() == 1)
			{
				Log::Info(L"Music: using custom track '{}'", custom[0]);
				return custom[0];
			}

			// Rebuild queue if empty or if track set changed.
			bool needsRefill = g_shuffleQueue.empty();
			if (!needsRefill)
			{
				// Ensure queued tracks still exist in the current set (simple check by size/membership of front).
				size_t found = 0;
				for (const auto& q : g_shuffleQueue)
				{
					if (std::find(custom.begin(), custom.end(), q) != custom.end()) found++;
				}
				if (found != g_shuffleQueue.size()) needsRefill = true;
			}

			if (needsRefill)
			{
				RefillShuffleQueue(custom, g_currentPath);
			}

			// On startup (not advancing) pick the front of a freshly shuffled queue.
			// On advance, also pop next.
			if (g_shuffleQueue.empty()) RefillShuffleQueue(custom, g_currentPath);
			std::wstring next = g_shuffleQueue.front();
			g_shuffleQueue.erase(g_shuffleQueue.begin());
			if (g_shuffleQueue.empty())
			{
				// Pre-reshuffle for next time, avoiding repeating the track we just picked.
				RefillShuffleQueue(custom, next);
			}
			Log::Info(L"Music: using custom track '{}'", next);
			return next;
		}

		// Fallback to bundled track.
		g_shuffleQueue.clear();
		const std::wstring path = TempMusicPath();
		if (!std::filesystem::exists(path))
		{
			ExtractBundledTrack();
		}
		return path;
	}

	void CloseDevice()
	{
		if (g_open || g_playing)
		{
			Mc(L"close " + std::wstring(kAlias));
		}
		g_open = false;
		g_playing = false;
		g_currentPath.clear();
	}

	bool OpenPath(const std::wstring& path)
	{
		if (path.empty()) { return false; }
		if (g_open && _wcsicmp(g_currentPath.c_str(), path.c_str()) == 0) { return true; }

		CloseDevice();

		const std::wstring cmd = L"open \"" + path + L"\" type mpegvideo alias " + kAlias;
		const MCIERROR err = Mc(cmd);
		if (err != 0)
		{
			Log::Error(L"Music: failed to open '{}' for playback", path);
			return false;
		}

		Mc(std::wstring(L"setaudio ") + kAlias + L" volume to 300");
		Log::Info(L"Music: opened '{}' ready for playback", path);
		g_open = true;
		g_currentPath = path;
		return true;
	}

	void StartPlayback()
	{
		if (!g_open) { return; }
		Mc(L"seek " + std::wstring(kAlias) + L" to start");
		if (!g_muted) { Mc(L"play " + std::wstring(kAlias)); }
		g_playing = true;
		g_keepLoop = true;
	}
}

namespace Music
{
	void Init()
	{
		if (g_ready) { return; }

		Log::Info("Music: initializing sound track");

		// Ensure custom music folder exists for the user.
		std::error_code ec;
		std::filesystem::create_directories(Utils::GetMusicDir(), ec);

		// Prepare fallback bundled track (extracted on demand by PickMusicPath).
		ExtractBundledTrack();

		const std::wstring path = PickMusicPath();
		if (!OpenPath(path)) { Log::Error("Music: no playable track available, the loader will be silent"); }
		g_ready = true;
	}

	void Play()
	{
		Init();
		if (!g_open) {
			const std::wstring path = PickMusicPath();
			OpenPath(path);
		}
		if (!g_open) { return; }

		if (!g_playing)
		{
			StartPlayback();
			Log::Info("Music: started the music loop");
		}
		else if (!g_muted)
		{
			// Ensure playback is actually running (e.g. after resume paths).
			const std::wstring mode = Mode();
			if (_wcsicmp(mode.c_str(), L"playing") != 0 && _wcsicmp(mode.c_str(), L"paused") != 0)
			{
				Mc(L"play " + std::wstring(kAlias));
			}
		}
	}

	void PlayInit() { Play(); }
	void PlayLaunch() { Play(); }
	void PlayInject() { Play(); }

	void Update()
	{
		if (!g_ready || !g_keepLoop || g_muted) { return; }

		// The mpegvideo driver does not accept a "repeat" flag here, so the
		// loop is manual: re-issue playback the moment the track reaches its end.
		// If custom tracks exist, pick the next one (random) when looping.
		const std::wstring mode = Mode();
		if (_wcsicmp(mode.c_str(), L"playing") == 0 || _wcsicmp(mode.c_str(), L"paused") == 0)
		{
			return;
		}

		const auto custom = GetCustomMusicFiles();
		if (!custom.empty())
		{
			if (custom.size() == 1)
			{
				// Single custom track: loop it.
				const std::wstring next = custom[0];
				if (!g_open || _wcsicmp(g_currentPath.c_str(), next.c_str()) != 0)
				{
					if (!OpenPath(next)) { return; }
				}
				StartPlayback();
			}
			else
			{
				const std::wstring next = PickMusicPath(true);
				if (!OpenPath(next)) { return; }
				StartPlayback();
			}
		}
		else
		{
			Mc(L"seek " + std::wstring(kAlias) + L" to start");
			Mc(L"play " + std::wstring(kAlias));
		}
	}

	void SetMuted(bool muted)
	{
		if (g_muted == muted) { return; }
		g_muted = muted;
		Log::Info("Music: playback muted = {}", muted);
		if (!g_open) { return; }

		if (muted)
		{
			// Pause playback in-place so unmuting resumes where it left off.
			Mc(L"pause " + std::wstring(kAlias));
		}
		else
		{
			// Resume if we were playing/looping; otherwise start playback.
			if (g_playing || g_keepLoop)
			{
				const std::wstring mode = Mode();
				if (_wcsicmp(mode.c_str(), L"paused") == 0)
				{
					Mc(L"resume " + std::wstring(kAlias));
				}
				else if (_wcsicmp(mode.c_str(), L"playing") != 0)
				{
					Mc(L"play " + std::wstring(kAlias));
				}
			}
			else
			{
				StartPlayback();
			}
		}
	}

	void Shutdown()
	{
		// Idempotent: the exit path calls this again after the profile-bridge
		// wait already closed the device (avoid a noisy MCI warning).
		if (!g_open && !g_playing) { return; }
		CloseDevice();
		g_keepLoop = false;
		g_ready = false;
		Log::Info("Music: shutdown complete");
	}
}
