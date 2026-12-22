#include "app/app.h"
#include "app/embedded_fonts.h"
#include "ui/ui.h"
#include "ui/widgets.h"
#include "Loader/Auth/Auth.h"
#include "Loader/DiscordRpc/DiscordRpc.h"
#include "Loader/Music/Music.h"
#include "Loader/ProfileBridge/ProfileBridge.h"
#include "Loader/Web/Web.h"
#include "Loader/Zip/Zip.h"
#include "Utils/Utils.h"
#include "Utils/xorstr.hpp"
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

using namespace ui;
using core::Col;
using core::Rect;
using core::Vec2;

namespace app {

static const float kBarHeight = kTitleBarHeight;
// How long the startup splash screen "loads" before handing over to the UI.
static const float kSplashDuration = 2.5f;
static const float kPaletteSpeed = 7.f;

// Liquid background palette per product (see MProduct comments in app.h).
// a = deep color, b = highlight color; rainbow selects the spectrum mode.
struct LiquidPalette {
    Col a, b;
    bool rainbow;
};

static LiquidPalette liquidPalette(int product) {
    switch (product) {
    default: return { Col::hex(0x000000, 1.f), Col::hex(0xFFFFFF, 1.f), true };  // Framework: full spectrum
    }
}

// ---------------------------------------------------------------------------
// Built-in "other free software" placeholders. Fill these in later.
// For entries with CPU-specific builds, set both urlAvx2/urlSse.
// For freetype-specific builds, set hasFreetype and the *Freetype* URLs.
// dllName (optional) is the DLL filename to extract from ZIP downloads.
// iconKey selects a built-in icon ("amalgam" supported).
// Leave URLs empty to show it as a placeholder.
// ---------------------------------------------------------------------------
struct BuiltinSoftware {
    const char* name;
    const char* version;
    const char* desc;
    const char* urlAvx2;
    const char* urlSse;
    const char* urlAvx2Freetype;
    const char* urlSseFreetype;
    const char* dllName;              // fallback DLL name to locate inside ZIP (optional)
    const char* dllNameAvx2;          // DLL name for AVX2 zip (optional)
    const char* dllNameSse;           // DLL name for SSE zip (optional)
    const char* dllNameAvx2Freetype;  // DLL name for AVX2 freetype zip (optional)
    const char* dllNameSseFreetype;   // DLL name for SSE freetype zip (optional)
    const char* iconKey;              // built-in icon key (optional)
    bool hasCpuTypes;
    bool hasFreetype;
};

static const BuiltinSoftware kExtraSoftware[] = {
    { "AstralMod OFFLINE", // Title
      "OFFLINED", // Version
      "For those who want Astral without the online features", //Description
      "https://sourcex.club/DLLs/Offline/AVX2.dll", //Normal URLs - AVX2
      "https://sourcex.club/DLLs/Offline/SSE.dll", //Normal URLs - SSE
      "", //FreeType URLs - AVX2
      "", //FreeType URLs - SSE
      "Astral.dll", // fallback DLL name
      "AVX2.dll", // AVX2 zip DLL name
      "SSE.dll", // SSE zip DLL name
      "", // AVX2 freetype zip DLL name
      "", // SSE freetype zip DLL name
      "logo", // icon
      true, // has CPU types
      false  // has freetype toggle
    },
    // Amalgam (GitHub Actions nightly zips). DLL names may need adjustment.
    { "Amalgam", // Title
      "Nightly", // Version
      "Fresh Amalgam Builds, Straight from their Repo", //Description
      "https://nightly.link/rei-2/Amalgam/workflows/msbuild/master/Amalgamx64ReleaseAVX2.zip", //Normal URLs - AVX2
      "https://nightly.link/rei-2/Amalgam/workflows/msbuild/master/Amalgamx64Release.zip", //Normal URLs - SSE
      "https://nightly.link/rei-2/Amalgam/workflows/msbuild/master/Amalgamx64ReleaseFreetypeAVX2.zip", //FreeType URLs - AVX2
      "https://nightly.link/rei-2/Amalgam/workflows/msbuild/master/Amalgamx64ReleaseFreetype.zip", //FreeType URLs - SSE
      "Amalgam.dll", // fallback DLL name
      "Amalgamx64ReleaseVX2.dll", // AVX2 zip DLL name
      "Amalgamx64Release.dll", // SSE zip DLL name
      "Amalgamx64ReleaseFreetypeAVX2.dll", // AVX2 freetype zip DLL name
      "Amalgamx64ReleaseFreetype.dll", // SSE freetype zip DLL name
      "amalgam", // icon
      true, // has CPU types
      true  // has freetype toggle
    },
};

static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) { char buf[8]; sprintf_s(buf, "\\u%04x", c); out += buf; }
            else out += (char)c;
        }
    }
    return out;
}

static std::string JsonUnescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[++i];
            switch (n) {
            case '\\': out += '\\'; break;
            case '"': out += '"'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            default: out += n; break;
            }
        } else {
            out += s[i];
        }
    }
    return out;
}

static std::string JsonGetString(const std::string& obj, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t k = obj.find(needle);
    if (k == std::string::npos) return {};
    size_t colon = obj.find(':', k + needle.size());
    if (colon == std::string::npos) return {};
    size_t q1 = obj.find('"', colon + 1);
    if (q1 == std::string::npos) return {};
    std::string val;
    for (size_t i = q1 + 1; i < obj.size(); ++i) {
        if (obj[i] == '\\' && i + 1 < obj.size()) { val += obj[i]; val += obj[i + 1]; ++i; continue; }
        if (obj[i] == '"') return JsonUnescape(val);
        val += obj[i];
    }
    return {};
}

static std::vector<std::string> JsonSplitObjects(const std::string& arr) {
    std::vector<std::string> out;
    int depth = 0;
    size_t start = std::string::npos;
    bool inStr = false;
    for (size_t i = 0; i < arr.size(); ++i) {
        char c = arr[i];
        if (inStr) {
            if (c == '\\' && i + 1 < arr.size()) { ++i; continue; }
            if (c == '"') inStr = false;
            continue;
        }
        if (c == '"') { inStr = true; continue; }
        if (c == '{') { if (depth == 0) start = i; depth++; }
        else if (c == '}') {
            depth--;
            if (depth == 0 && start != std::string::npos) { out.push_back(arr.substr(start, i - start + 1)); start = std::string::npos; }
        }
    }
    return out;
}

static std::string WStringToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], len, nullptr, nullptr);
    return out;
}

static std::wstring Utf8ToWString(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], len);
    return out;
}

static void EnsureConfigDir() {
    std::error_code ec;
    std::filesystem::create_directories(Utils::GetLocalConfigDir(), ec);
    std::filesystem::create_directories(Utils::GetMusicDir(), ec);
}

const char* buildStamp() {
    static const char stamp[] = __TIMESTAMP__;
    return stamp;
}

const char* stageLabel(Stage s, const char* error) {
    switch (s) {
    case Stage::WaitingForSteam: return "Waiting for Steam Client";
    case Stage::EnablingBypass:  return "Enabling VACSAFE Module";
    case Stage::WaitingForGame:  return "Waiting for TF2";
    case Stage::WaitingForClient: return "Waiting for Client";
    case Stage::Loading:         return "Initializing Preloader";
    case Stage::Done:            return "Framework Module Loaded";
    case Stage::Failed:          return error && *error ? error : "Initialization failed";
    default:                     return "";
    }
}

bool App::init(ID3D11Device* dev, const LaunchInfo& launchInfo) {
    m_dev = dev;
    Log::Info("App: init (silent = {}, offline = {}, debug = {}, useLL = {}, secure = {}, nobypass = {}, hijack = {})",
              launchInfo.Silent, launchInfo.Offline, launchInfo.Debug, launchInfo.UseLL, launchInfo.Secure,
              launchInfo.NoBypass, launchInfo.HijackThread);
    ui::FontData fd;
    fd.semiBold = kInterSemiBold;
    fd.semiBoldSize = kInterSemiBold_size;
    fd.bold = kInterBold;
    fd.boldSize = kInterBold_size;

    if (!ui::init(dev, fd)) return false;

    m_launchInfo = &launchInfo;
    m_launch = launchInfo;

    // Restore the persisted secure-mode selections (VAC state, loading method,
    // ManualMap suboption). Launch arguments override the stored values and the
    // result is mirrored into m_launch so -inject auto-starts use it too.
    restoreSecureMode();

    // Load local config (sidecar folder + custom links). On first launch this
    // prompts for a sidecar DLL folder and saves Settings.json.
    ensureSettingsLoaded();
    refreshPayloads();
    m_cpuType = (int)Utils::GetSettingDWord("CpuType", 0);
    if (m_cpuType < 0 || m_cpuType > 1) m_cpuType = 0;
    m_freetype = Utils::GetSettingDWord("FreeType", 0) != 0;

    m_fieldUser = Utils::GetStrSetting("Username");
    m_guestName = Utils::GetStrSetting("GuestUsername");

    // -offline: skip the login screen, but only for users who have logged in
    // at least once (a saved Username is the proof of a prior successful login).
    if (launchInfo.Offline) {
        if (!m_fieldUser.empty()) {
            m_auth = AuthState::Offline;
            Log::Info("App: offline mode via -offline (prior login as '{}')", m_fieldUser);
        } else {
            Log::Warn("App: -offline ignored - no prior login found, showing the login screen");
        }
    }

    // Silent Discord token restore: returning users with a stored session skip
    // the login screen entirely. A valid stored access token (refreshed if
    // needed) takes precedence over the offline flag.
    DiscordOAuth::Session restored = DiscordOAuth::EnsureLoggedIn();
    if (restored.ok) {
        std::lock_guard<std::mutex> lock(m_authMutex);
        m_auth = AuthState::Ready;
        m_user = restored.username;
        m_discordSession = restored;
        Utils::SetStrSetting("Username", restored.username);
        Auth::FetchMeta(m_version, m_changelog, m_status);
        Log::Info("App: restored Discord session for {}", restored.username);
    }

    // -silent: disable the loader music (the sound module gates playback).
    m_musicMuted = launchInfo.Silent;
    if (m_musicMuted) Music::SetMuted(true);

    m_assets.load(dev);
    return true;
}

void App::shutdown() {
    Log::Info("App: shutdown");
    if (m_loginThread.joinable()) m_loginThread.join();
    if (m_testThread.joinable()) m_testThread.join();
    ProfileBridge::Stop();
    m_inject.shutdown();
    for (auto& link : m_customLinks) gfx::releaseImage(link.icon);
    m_assets.unload();
    ui::shutdown();
}

void App::beginDiscordAuth() {
    if (m_loginThread.joinable()) return;

    {
        std::lock_guard<std::mutex> lock(m_authMutex);
        m_auth = AuthState::Busy;
        m_authError.clear();
    }
    m_loginThread = std::thread([this]() { discordWorker(); });
}

void App::discordWorker() {
    DiscordOAuth::Session session = DiscordOAuth::EnsureLoggedIn();
    if (!session.ok) {
        session = DiscordOAuth::Authenticate();
    }

    std::lock_guard<std::mutex> lock(m_authMutex);
    if (session.ok) {
        m_user = session.username;
        m_discordSession = session;
        m_auth = AuthState::Ready;
        m_authError.clear();
        Utils::SetStrSetting("Username", session.username);
        Auth::FetchMeta(m_version, m_changelog, m_status);
    } else {
        m_authError = session.error;
        m_auth = AuthState::Login;
    }
}

// void App::goOffline() {
//     std::lock_guard<std::mutex> lock(m_authMutex);
//     m_auth = AuthState::Offline;
//     m_authError.clear();
//     Utils::SetStrSetting("Username", m_fieldUser);
// }

// Secure mode: restores the persisted VAC state, loading method and ManualMap
// suboption. Explicit launch arguments (-secure / -nobypass / -ll) take
// precedence over the stored selections, then everything is mirrored into the
// working LaunchInfo so even a headless -inject auto-start uses them.
void App::restoreSecureMode() {
    m_vacMode = (int)Utils::GetSettingDWord("VACMode", 1);
    m_loadMethod = (int)Utils::GetSettingDWord("LoadMethod", 1);
    m_mapMode = (int)Utils::GetSettingDWord("MapMode", 0);
    m_cloakErasePe = Utils::GetSettingDWord("CloakErasePE", 1) != 0;
    m_cloakFakePe = Utils::GetSettingDWord("CloakFakePE", 0) != 0;
    m_cloakHideModule = Utils::GetSettingDWord("CloakHideModule", 0) != 0;
    m_cloakHideThread = Utils::GetSettingDWord("CloakHideThread", 0) != 0;
    m_scramblePe = Utils::GetSettingDWord("CloakScramble", 0) != 0;
    m_staticTls = Utils::GetSettingDWord("StaticTls", 0) != 0;

    if (m_vacMode < 0 || m_vacMode > 2) m_vacMode = 1;
    if (m_loadMethod < 0 || m_loadMethod > (int)LoadMethod::APC) m_loadMethod = (int)LoadMethod::ManualMap;
    if (m_mapMode < 0 || m_mapMode > 1) m_mapMode = 0;
    // ErasePE/FakePE are mutually exclusive; normalize any legacy both-on state.
    if (m_cloakFakePe) m_cloakErasePe = false;

    if (m_launch.NoBypass) m_vacMode = 0;
    else if (m_launch.Secure) m_vacMode = 2;
    if (m_launch.UseLL) m_loadMethod = (int)LoadMethod::LoadLib;

    applySecureMode(m_launch);
    Log::Info("App: secure mode restored (vac = {}, loading = {}, map = {}, erasePe = {}, fakePe = {}, "
              "hideMod = {}, hideThread = {}, scramble = {}, staticTls = {})",
              m_vacMode, m_loadMethod, m_mapMode, m_cloakErasePe, m_cloakFakePe,
              m_cloakHideModule, m_cloakHideThread, m_scramblePe, m_staticTls);
}

void App::applySecureMode(LaunchInfo& info) const {
    info.NoBypass = m_vacMode == 0;
    info.Secure = m_vacMode == 2;
    info.Method = static_cast<LoadMethod>((std::clamp)(m_loadMethod, 0, (int)LoadMethod::APC));
    info.UseLL = info.Method == LoadMethod::LoadLib; // legacy compat
    // "Ultra" only enables thread hijack for ManualMap.
    info.HijackThread = (info.Method == LoadMethod::ManualMap) && (m_mapMode == 1);
    info.StaticTls = (info.Method == LoadMethod::ManualMap) && m_staticTls;
    info.Cloak.ErasePE = m_cloakErasePe;
    info.Cloak.FakePE = m_cloakFakePe;
    info.Cloak.HideModule = m_cloakHideModule;
    info.Cloak.HideThread = m_cloakHideThread;
    info.Cloak.Scramble = m_scramblePe;
}

void App::persistSecureMode() const {
    Utils::SetSettingDWord("VACMode", (DWORD)m_vacMode);
    Utils::SetSettingDWord("LoadMethod", (DWORD)m_loadMethod);
    Utils::SetSettingDWord("MapMode", (DWORD)m_mapMode);
    Utils::SetSettingDWord("CloakErasePE", m_cloakErasePe ? 1u : 0u);
    Utils::SetSettingDWord("CloakFakePE", m_cloakFakePe ? 1u : 0u);
    Utils::SetSettingDWord("CloakHideModule", m_cloakHideModule ? 1u : 0u);
    Utils::SetSettingDWord("CloakHideThread", m_cloakHideThread ? 1u : 0u);
    Utils::SetSettingDWord("CloakScramble", m_scramblePe ? 1u : 0u);
    Utils::SetSettingDWord("StaticTls", m_staticTls ? 1u : 0u);
}

void App::ensureSettingsLoaded() {
    if (m_settingsLoaded) return;
    m_settingsLoaded = true;
    loadSettingsJson();
    loadCustomLinks();
}

void App::loadSettingsJson() {
    EnsureConfigDir();
    const auto path = Utils::GetSettingsJsonPath();
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        // First launch: ask the user for a custom sidecar folder.
        if (!m_sidecarPrompted) {
            m_sidecarPrompted = true;
            const std::wstring picked = Utils::PickFolderDialog(L"Select a folder to load custom DLLs from (Cancel to skip)");
            if (!picked.empty()) {
                m_sidecarFolder = picked;
            }
            saveSettingsJson();
        }
        return;
    }

    try {
        const Binary data = Utils::ReadBinaryFile(path.wstring());
        const std::string text(data.begin(), data.end());
        m_sidecarFolder = Utf8ToWString(JsonGetString(text, "sidecarFolder"));
    } catch (...) {
        Log::Warn("App: failed to read Settings.json");
    }
}

void App::saveSettingsJson() const {
    EnsureConfigDir();
    const auto path = Utils::GetSettingsJsonPath();
    std::ostringstream ss;
    ss << "{\n";
    ss << "  \"sidecarFolder\": \"" << JsonEscape(WStringToUtf8(m_sidecarFolder)) << "\"\n";
    ss << "}\n";
    const std::string out = ss.str();
    const Binary data(out.begin(), out.end());
    Utils::WriteBinaryFile(path.wstring(), data);
}

void App::loadCustomLinks() {
    m_customLinks.clear();
    const auto path = Utils::GetExternalsJsonPath();
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) return;

    try {
        const Binary data = Utils::ReadBinaryFile(path.wstring());
        const std::string text(data.begin(), data.end());
        for (const auto& obj : JsonSplitObjects(text)) {
            CustomLink link;
            link.name = JsonGetString(obj, "name");
            link.iconPath = JsonGetString(obj, "icon");
            link.avx2Url = JsonGetString(obj, "avx2");
            link.sseUrl = JsonGetString(obj, "sse");
            link.avx2FreetypeUrl = JsonGetString(obj, "avx2Freetype");
            link.sseFreetypeUrl = JsonGetString(obj, "sseFreetype");
            link.dllName = JsonGetString(obj, "dllName");
            link.dllNameAvx2 = JsonGetString(obj, "avx2DllName");
            link.dllNameSse = JsonGetString(obj, "sseDllName");
            link.dllNameAvx2Freetype = JsonGetString(obj, "avx2FreetypeDllName");
            link.dllNameSseFreetype = JsonGetString(obj, "sseFreetypeDllName");
            // Backward compat: if per-link names missing, fall back to dllName.
            if (link.dllNameAvx2.empty()) link.dllNameAvx2 = link.dllName;
            if (link.dllNameSse.empty()) link.dllNameSse = link.dllName;
            if (link.dllNameAvx2Freetype.empty()) link.dllNameAvx2Freetype = link.dllName;
            if (link.dllNameSseFreetype.empty()) link.dllNameSseFreetype = link.dllName;
            if (link.name.empty()) link.name = "Custom Link";
            if (!link.avx2Url.empty() || !link.sseUrl.empty() || !link.avx2FreetypeUrl.empty() || !link.sseFreetypeUrl.empty()) {
                m_customLinks.push_back(std::move(link));
            }
        }
        Log::Info("App: loaded {} custom link(s) from Externals.json", m_customLinks.size());
    } catch (...) {
        Log::Warn("App: failed to read Externals.json");
    }
}

void App::saveCustomLinks() const {
    EnsureConfigDir();
    const auto path = Utils::GetExternalsJsonPath();
    std::ostringstream ss;
    ss << "[\n";
    for (size_t i = 0; i < m_customLinks.size(); ++i) {
        const auto& l = m_customLinks[i];
        ss << "  {\n";
        ss << "    \"name\": \"" << JsonEscape(l.name) << "\",\n";
        ss << "    \"icon\": \"" << JsonEscape(l.iconPath) << "\",\n";
        ss << "    \"avx2\": \"" << JsonEscape(l.avx2Url) << "\",\n";
        ss << "    \"sse\": \"" << JsonEscape(l.sseUrl) << "\",\n";
        ss << "    \"avx2Freetype\": \"" << JsonEscape(l.avx2FreetypeUrl) << "\",\n";
        ss << "    \"sseFreetype\": \"" << JsonEscape(l.sseFreetypeUrl) << "\",\n";
        ss << "    \"dllName\": \"" << JsonEscape(l.dllName) << "\",\n";
        ss << "    \"avx2DllName\": \"" << JsonEscape(l.dllNameAvx2) << "\",\n";
        ss << "    \"sseDllName\": \"" << JsonEscape(l.dllNameSse) << "\",\n";
        ss << "    \"avx2FreetypeDllName\": \"" << JsonEscape(l.dllNameAvx2Freetype) << "\",\n";
        ss << "    \"sseFreetypeDllName\": \"" << JsonEscape(l.dllNameSseFreetype) << "\"\n";
        ss << "  }" << (i + 1 < m_customLinks.size() ? "," : "") << "\n";
    }
    ss << "]\n";
    const std::string out = ss.str();
    const Binary data(out.begin(), out.end());
    Utils::WriteBinaryFile(path.wstring(), data);
}

void App::promptAddCustomLink() {
    m_showAddLink = true;
    m_newLinkName.clear();
    m_newLinkIcon.clear();
    m_newLinkAvx2.clear();
    m_newLinkSse.clear();
    m_newLinkDllName.clear();
    m_newLinkDllNameAvx2.clear();
    m_newLinkDllNameSse.clear();
    {
        std::lock_guard<std::mutex> lock(m_testMutex);
        m_testResult.clear();
        m_testOk = false;
    }
}

void App::ensureCustomLinkIcons() {
    if (!m_dev) return;
    for (auto& link : m_customLinks) {
        if (link.iconTried || link.iconPath.empty()) continue;
        link.iconTried = true;
        const std::wstring wpath = Utf8ToWString(link.iconPath);
        if (!gfx::loadImage(m_dev, wpath, link.icon)) {
            Log::Warn("App: failed to load custom link icon '{}'", link.iconPath);
        }
    }
}

void App::refreshPayloads() {
    m_payloads = Utils::EnumSidecarPayloads();
    m_payloadsInit = true;
}

std::vector<App::ProductEntry> App::buildProductList() {
    std::vector<ProductEntry> out;

    // Built-in: AstralMod (CPU type chosen by suboption).
    out.push_back({ ProductKind::BuiltinAstral, 0, "AstralMod", "AVX2/SSE", "Framework loader for TF2" });

    // Other free software placeholders (fill in later in kExtraSoftware).
    for (int i = 0; i < (int)(sizeof(kExtraSoftware) / sizeof(kExtraSoftware[0])); ++i) {
        const auto& s = kExtraSoftware[i];
        out.push_back({ ProductKind::BuiltinPlaceholder, i,
            s.name ? s.name : "Software",
            s.version ? s.version : "",
            s.desc ? s.desc : "" });
    }

    // Sidecar DLLs from exe dir + custom sidecar folder.
    for (int i = 0; i < (int)m_payloads.size(); ++i) {
        const std::wstring stem = std::filesystem::path(m_payloads[i]).stem().wstring();
        std::string name = WStringToUtf8(stem);
        if (name.empty()) name = "DLL";
        out.push_back({ ProductKind::SidecarDll, i, name, "External", "A DLL payload from the sidecar folder" });
    }

    // Custom links from Externals.json.
    for (int i = 0; i < (int)m_customLinks.size(); ++i) {
        const auto& l = m_customLinks[i];
        out.push_back({ ProductKind::CustomLink, i, l.name.empty() ? "Custom Link" : l.name, "Custom", "Custom link entry" });
    }

    return out;
}

void App::launch() {
    if (m_inject.active()) return;

    // Resolve the selected unified product entry.
    const auto products = buildProductList();
    const int sel = (m_selectedProduct >= 0 && m_selectedProduct < (int)products.size()) ? m_selectedProduct : 0;
    const ProductEntry& entry = products[sel];

    m_launch.URL.clear();
    m_launch.File.clear();
    m_launch.NoLocalFallback = false;
    m_launch.DllName.clear();

    // Apply CPU type / freetype for products that support it.
    const int cpu = (m_cpuType == 1) ? 1 : 0; // 0=AVX2, 1=SSE
    const bool freetype = m_freetype;

    struct Picked { std::string url; std::string dllName; };
    auto pick = [&](const char* avx2, const char* sse, const char* avx2Ft, const char* sseFt,
                    const char* dllAvx2, const char* dllSse, const char* dllAvx2Ft, const char* dllSseFt,
                    const char* dllFallback) -> Picked {
        const bool useFt = freetype;
        const char* chosenUrl = nullptr;
        const char* chosenDll = nullptr;
        if (cpu == 1) {
            if (useFt && sseFt && *sseFt) { chosenUrl = sseFt; chosenDll = dllSseFt; }
            else { chosenUrl = sse; chosenDll = dllSse; }
        } else {
            if (useFt && avx2Ft && *avx2Ft) { chosenUrl = avx2Ft; chosenDll = dllAvx2Ft; }
            else { chosenUrl = avx2; chosenDll = dllAvx2; }
        }
        // Fallback to the other CPU URL if selected one is missing.
        if ((!chosenUrl || !*chosenUrl) && cpu == 1) { chosenUrl = avx2; chosenDll = dllAvx2; }
        if ((!chosenUrl || !*chosenUrl) && cpu == 0) { chosenUrl = sse; chosenDll = dllSse; }
        Picked p;
        p.url = chosenUrl ? std::string(chosenUrl) : std::string();
        p.dllName = (chosenDll && *chosenDll) ? std::string(chosenDll) : (dllFallback ? std::string(dllFallback) : std::string());
        return p;
    };

    if (entry.kind == ProductKind::BuiltinAstral) {
        m_launch.Product = cpu; // 0 = AVX2, 1 = SSE (legacy loader mapping)
        if (m_launchInfo && !m_launchInfo->URL.empty()) {
            m_launch.URL = m_launchInfo->URL; // explicit -url override
        } else {
            const char* setting = cpu == 1 ? "SSEUrl" : "AVX2Url";
            const char* fallback = cpu == 1
                ? "https://sourcex.club/DLLs/SSE.dll" // This is where you set your own software if you wish
                : "https://sourcex.club/DLLs/AVX2.dll"; // I highly recommend your software uses both CPU types
            const std::string url = Utils::GetStrSetting(setting, fallback);
            m_launch.URL.assign(url.begin(), url.end());
        }
    } else if (entry.kind == ProductKind::BuiltinPlaceholder) {
        const BuiltinSoftware& sw = kExtraSoftware[entry.index];
        m_launch.Product = 0;
        m_launch.NoLocalFallback = true;
        const Picked p = pick(sw.urlAvx2, sw.urlSse, sw.urlAvx2Freetype, sw.urlSseFreetype,
                              sw.dllNameAvx2, sw.dllNameSse, sw.dllNameAvx2Freetype, sw.dllNameSseFreetype,
                              sw.dllName);
        if (p.url.empty()) {
            Log::Warn("App: selected software '{}' has no URL configured", sw.name);
            m_customLinkStatus = "This software entry has no URL configured yet.";
            m_customLinkStatusT = 4.f;
            return;
        }
        m_launch.URL.assign(p.url.begin(), p.url.end());
        m_launch.DllName = p.dllName;
    } else if (entry.kind == ProductKind::SidecarDll) {
        // Map to legacy sidecar index (2 + index in sidecar list).
        m_launch.Product = 2 + entry.index;
        // Use the actual path directly (supports custom sidecar folder).
        if (entry.index >= 0 && entry.index < (int)m_payloads.size()) {
            m_launch.File = m_payloads[entry.index];
        }
    } else if (entry.kind == ProductKind::CustomLink) {
        const CustomLink& link = m_customLinks[entry.index];
        const Picked p = pick(link.avx2Url.c_str(), link.sseUrl.c_str(),
                              link.avx2FreetypeUrl.c_str(), link.sseFreetypeUrl.c_str(),
                              link.dllNameAvx2.c_str(), link.dllNameSse.c_str(),
                              link.dllNameAvx2Freetype.c_str(), link.dllNameSseFreetype.c_str(),
                              link.dllName.c_str());
        if (p.url.empty()) {
            m_customLinkStatus = "This custom link has no URL configured.";
            m_customLinkStatusT = 4.f;
            return;
        }
        m_launch.Product = 0;
        m_launch.NoLocalFallback = true;
        m_launch.URL.assign(p.url.begin(), p.url.end());
        m_launch.DllName = p.dllName;
    }

    // The secure-mode selections made on the product screen (VAC state,
    // loading method, ManualMap suboption).
    applySecureMode(m_launch);

    const char* vacName = m_launch.NoBypass ? "unsafe (VAC not bypassed)"
        : (m_launch.Secure ? "safe (VACSAFE forced)" : "auto (VACSAFE when needed)");
    auto methodName = [](const LaunchInfo& li) -> const char* {
        switch (li.Method) {
        case LoadMethod::LoadLib:     return "LoadLibrary";
        case LoadMethod::ManualMap:       return li.HijackThread ? "ManualMap ultra (thread hijack)" : "ManualMap standard";
        case LoadMethod::LdrLoadDll:      return "LdrLoadDll";
        case LoadMethod::NtCreateThreadEx:return "NtCreateThreadEx";
        case LoadMethod::ThreadHijack:    return "ThreadHijack (LoadLibrary)";
        case LoadMethod::APC:             return "APC (LoadLibrary)";
        default:                          return "ManualMap";
        }
    };
    Log::Info("App: launch pressed (selection '{}', cpu {}, freetype {}, vac {}, {}, staticTls={}, "
              "cloak[erase={},fakePE={},hide={},hideThread={},scramble={}])",
              entry.name, cpu, freetype ? 1 : 0, vacName, methodName(m_launch), m_launch.StaticTls,
              m_launch.Cloak.ErasePE, m_launch.Cloak.FakePE, m_launch.Cloak.HideModule,
              m_launch.Cloak.HideThread, m_launch.Cloak.Scramble);

    // The single music track keeps looping through the launch.
    Music::PlayLaunch();

    // Only Astral uses the profile bridge (DLL reads username from loader).
    m_waitForProfileBridge = (entry.kind == ProductKind::BuiltinAstral);
    if (m_waitForProfileBridge) {
        // Stay available after injection until the DLL announces that its menu is
        // actually usable, then hand over the display-only Discord profile.
        ProfileBridge::Start(m_discordSession);
    } else {
        ProfileBridge::Stop();
    }

    // Bypass behaviour is decided at startup (no args / -secure / -nobypass).
    m_inject.start(m_launch);
}

void App::autoStart() {
    if (m_inject.active()) return;

    // -inject is the Astral auto-launch path.
    m_waitForProfileBridge = true;
    ProfileBridge::Start(m_discordSession);

    m_inject.start(m_launch);
}

static bool muteButton(const char* name, const Rect& r, bool muted) {
    const uint32_t wid = id(name);
    const bool over = hovered(wid, r);
    const bool result = clicked(wid, r);
    const float hoverT = core::easeOutCubic(anim(wid, 0, over ? 1.f : 0.f, 16.f));

    if (hoverT > 0.01f)
        dl().circle(r.center(), r.w * 0.5f, Col::hex(0xFFFFFF, 0.16f * hoverT));

    const Col line = Col::hex(0xFFFFFF, 0.88f + 0.12f * hoverT);
    const Vec2 c = r.center();
    // Speaker body + cone.
    dl().rect(Rect(c.x - 5.f, c.y - 2.f, 3.f, 4.f), line, 0.5f);
    dl().line(Vec2(c.x - 2.f, c.y - 2.f), Vec2(c.x + 1.5f, c.y - 5.f), 1.2f, line);
    dl().line(Vec2(c.x + 1.5f, c.y - 5.f), Vec2(c.x + 1.5f, c.y + 5.f), 1.2f, line);
    dl().line(Vec2(c.x + 1.5f, c.y + 5.f), Vec2(c.x - 2.f, c.y + 2.f), 1.2f, line);

    if (muted) {
        dl().line(Vec2(c.x + 3.5f, c.y - 3.5f), Vec2(c.x + 8.f, c.y + 3.5f), 1.4f, Col(1.f, 0.45f, 0.45f, 0.95f));
        dl().line(Vec2(c.x + 8.f, c.y - 3.5f), Vec2(c.x + 3.5f, c.y + 3.5f), 1.4f, Col(1.f, 0.45f, 0.45f, 0.95f));
    } else {
        dl().arc(Vec2(c.x + 2.5f, c.y), 3.2f, 1.0f, -0.85f, 0.85f, line);
        dl().arc(Vec2(c.x + 2.5f, c.y), 5.8f, 1.0f, -0.85f, 0.85f, Col::hex(0xFFFFFF, 0.55f + 0.10f * hoverT));
    }
    return result;
}

void App::screenSplash(float alpha) {
    if (alpha <= 0.004f) return;
    Theme& t = theme();
    gfx::Image* splash = m_assets.splash.valid() ? &m_assets.splash : nullptr;

    // Loading progress 0..1 clocked by the splash duration, with an intro
    // phase (image pops in) and an exit phase driven by the bootBlend fade.
    const float p = core::clamp01(m_boot / kSplashDuration);
    const float entry = core::clamp01(m_boot / 0.55f);
    const float outT = 1.f - alpha;

    // Anchored to the window center so the floating splash sits dead-centre
    // and the incoming main window (also centred) springs beneath it.
    const float cx = g().width * 0.5f;
    const float cy = g().height * 0.5f;

    const float imgW = splash ? (std::min)(232.f, g().width - 64.f) : 0.f;
    const float imgH = splash ? imgW / splash->aspect() : 0.f;
    const float barW = 204.f;
    const float barH = 4.f;
    const float blockH = imgH + 16.f + barH + 24.f;

    // Spring into place during entry, zoom + slide up during exit.
    const float pop = core::easeOutBack(entry);
    const float rise = (1.f - core::easeOutCubic(entry)) * 10.f;
    const float scale = (splash ? pop * (1.f + outT * 0.09f) : 1.f);
    const float dy = rise - outT * 14.f;
    const float imgA = splash ? alpha * core::easeOutCubic(entry) : 0.f;

    const float top = cy - blockH * 0.5f + dy - (splash ? imgH * 0.5f : 0.f);

    if (splash) {
        // Soft glow behind the artwork while it is in view.
        const Rect imgBox(cx - imgW * scale * 0.5f, top - imgH * scale * 0.5f + imgH * 0.5f * (1.f - scale),
                          imgW * scale, imgH * scale);
        if (imgA > 0.01f) {
            dl().shadow(imgBox.shrink(-4.f), t.focus.alpha(0.20f * imgA), 26.f, 14.f, Vec2(0.f, 6.f));
            dl().image(splash->srv, imgBox, Col(1.f, 1.f, 1.f, imgA), 10.f);
        }
    }

    // Loading bar: track + eased fill + travelling shimmer.
    const Rect track(cx - barW * 0.5f, top + imgH + 16.f, barW, barH);
    dl().rect(track, Col(1.f, 1.f, 1.f, 0.10f * alpha), barH * 0.5f);
    dl().border(track.shrink(0.5f), Col(1.f, 1.f, 1.f, 0.14f * alpha), 1.f, barH * 0.5f - 0.5f);

    const float fillW = track.w * core::easeInOutCubic(p);
    if (fillW > 0.5f) {
        const Rect fill(track.x, track.y, fillW, track.h);
        dl().shadow(fill, t.focus.alpha(0.30f * alpha), 8.f, barH * 0.5f, Vec2());
        dl().rect(fill, t.focus.alpha(0.9f * alpha), barH * 0.5f);

        if (fillW > 20.f) {
            const float phase = 0.5f + 0.5f * std::sin(g().time * 2.4f);
            const float shx = (std::max)(fill.x + 4.f, (std::min)(fill.r() - 16.f, fill.x + 8.f + (track.w - 16.f) * phase));
            dl().rect(Rect(shx, track.y, 12.f, track.h), Col(1.f, 1.f, 1.f, 0.38f * alpha), barH * 0.5f);
        }
    }

    // Stage label (crossfades between steps) + percentage readout.
    const Rect labelBox(cx - barW * 0.5f, track.b() + 9.f, barW, 12.f);
    const char* steps[] = { "Loading resources", "Preparing components", "Finalizing framework" };
    const float centers[] = { 0.17f, 0.5f, 0.83f };
    for (int i = 0; i < 3; ++i) {
        const float wa = core::clamp01(1.f - std::fabs(p - centers[i]) * 7.f);
        if (wa > 0.01f)
            ui::text(fonts().body, labelBox, steps[i], Col(1.f, 1.f, 1.f, 0.75f * wa * alpha),
                     AlignH::Left, AlignV::Middle);
    }
    std::string pct = std::to_string((int)(p * 100.f)) + "%";
    ui::text(fonts().body, labelBox, pct.c_str(), Col(1.f, 1.f, 1.f, 0.55f * alpha), AlignH::Right, AlignV::Middle);
}

void App::screenLogin(const Rect& panel, float alpha) {
    if (alpha <= 0.004f) return;
    Theme& t = theme();

    AuthState auth;
    std::string authError;
    {
        std::lock_guard<std::mutex> lock(m_authMutex);
        auth = m_auth;
        authError = m_authError;
    }
    const bool busy = auth == AuthState::Busy;

    const float x = std::floor(panel.x + 22.f);
    const float w = panel.w - 44.f;
    const float y0 = panel.y + kBarHeight + 10.f;

    if (!busy) {
        const float rise = core::easeOutCubic(anim(id("login.title"), 0, 1.f, 6.f));
        Rect titleBox(panel.x, y0 + (1.f - rise) * 6.f, panel.w, 22.f);
        ui::textShadow(fonts().title, titleBox, "Sign in", t.text.alpha(alpha), AlignH::Center, AlignV::Middle,
                       0.6f, 0.6f, 1.f);
    }

    const float formY = y0 + (busy ? 0.f : 26.f);
    Rect discordRect(x, formY + 26.f, w, 38.f);

    const bool pressedButton = busy ? false : button("login.discord", discordRect, "Sign in with Discord");

    if (!busy && pressedButton) beginDiscordAuth();

    if (busy) {
        spinnerRing(Vec2(discordRect.center().x - 20.f, discordRect.center().y), 9.f, 2.f, t.focus, t.barGlow, alpha);
        ui::text(fonts().body, Rect(discordRect.x + 12.f, discordRect.y, discordRect.w - 24.f, discordRect.h),
                 "Contacting Discord...", t.text.alpha(0.85f * alpha), AlignH::Left, AlignV::Middle);
    }

    if (!authError.empty() && !busy) {
        Rect errBox(panel.x + 16.f, discordRect.b() + 8.f, panel.w - 32.f, 16.f);
        ui::text(fonts().body, errBox, authError.c_str(), Col(1.f, 0.55f, 0.52f, alpha), AlignH::Center, AlignV::Middle);
    }

    if (!busy && !pressedButton) {
        const Rect nameRect(x, discordRect.b() + 34.f, w, 32.f);
        const bool submitted = textField("login.guestName", nameRect, m_guestName, "Guest username", false);
        if (button("login.guest", Rect(x, nameRect.b() + 8.f, w, 32.f), "Continue as guest") || submitted) {
            const size_t start = m_guestName.find_first_not_of(" \t\r\n");
            const size_t end = m_guestName.find_last_not_of(" \t\r\n");
            const std::string name = start == std::string::npos ? "Guest" : m_guestName.substr(start, end - start + 1);
            std::lock_guard<std::mutex> lock(m_authMutex);
            if (name.size() > 32 || name.find_first_of("\t\r\n") != std::string::npos ||
                !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), static_cast<int>(name.size()), nullptr, 0)) {
                m_authError = "Enter a valid guest name (up to 32 UTF-8 bytes).";
            } else {
                m_discordSession = {};
                m_discordSession.username = name;
                m_user = name;
                m_authError.clear();
                m_auth = AuthState::Guest;
                Utils::SetStrSetting("GuestUsername", name);
            }
        }
    }
}

// Draws the det/undet status pill with an animated glow.
void statusPill(const Rect& r, const std::string& status, float alpha) {
    if (status.empty()) return;
    Theme& t = theme();
    const bool detected = status == "detected";
    const bool undetected = status == "undetected";

    Col fill = Col::hex(0x292929, 0.90f * alpha);
    Col accent = Col::hex(0x696969, alpha);
    const char* label = "Unknown";
    if (detected) { accent = Col::hex(0xFF5A5A, alpha); label = "Detected"; }
    if (undetected) { accent = Col::hex(0x4ADE80, alpha); label = "Undetected"; }

    const float breathe = 0.5f + 0.5f * std::sin(g().time * (undetected ? 2.6f : 4.f));
    const float pulse = undetected || detected ? 0.6f + 0.4f * breathe : 0.35f;

    if (undetected || detected)
        dl().shadow(r, accent.alpha((0.16f + 0.14f * breathe) * alpha), 12.f, r.h * 0.5f, Vec2());

    dl().rect(r, fill, r.h * 0.5f);
    dl().border(r.shrink(0.5f), accent.alpha((0.25f + 0.45f * pulse) * alpha), 1.f, r.h * 0.5f - 0.5f);

    dl().circle(Vec2(r.x + 12.f, r.center().y), 2.6f + breathe * (undetected ? 1.0f : 0.3f), accent.alpha(alpha * pulse));

    ui::text(fonts().body, Rect(r.x + 20.f, r.y, r.w - 20.f, r.h), label, t.text.alpha(0.92f * alpha),
             AlignH::Left, AlignV::Middle);
}

void App::screenProduct(const Rect& panel, float alpha) {
    if (alpha <= 0.004f) return;
    Theme& t = theme();

    AuthState auth;
    std::string user, version, status;
    {
        std::lock_guard<std::mutex> lock(m_authMutex);
        auth = m_auth;
        user = m_user;
        version = m_version;
        status = m_status;
    }
    const bool onlined = auth == AuthState::Ready;
    const float top = panel.y + kBarHeight;

    ensureSettingsLoaded();
    if (!m_payloadsInit) refreshPayloads();
    ensureCustomLinkIcons();

    const auto products = buildProductList();
    if (m_selectedProduct < 0 || m_selectedProduct >= (int)products.size()) m_selectedProduct = 0;
    const ProductEntry& sel = products[m_selectedProduct];

    // ---- Left column: software list ----
    const float lx = panel.x + 14.f;
    const float lw = 180.f;
    Rect leftCard(lx, top + 8.f, lw, panel.b() - 8.f - top - 8.f);
    const float cardR = 10.f;
    dl().rect(leftCard, t.row.alpha(0.0f), cardR);
    dl().border(leftCard.shrink(0.5f), Col::hex(0xFFFFFF, 0.06f * alpha), 1.f, cardR - 0.5f);

    ui::text(fonts().body, Rect(leftCard.x + 12.f, leftCard.y + 10.f, leftCard.w - 24.f, 14.f), "SOFTWARE",
             Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);

    // "Add Custom Link" button at bottom of the list.
    Rect addLinkBtn(leftCard.x + 8.f, leftCard.b() - 34.f, leftCard.w - 16.f, 24.f);
    if (button("product.addlink", addLinkBtn, "+ Add Custom Link")) {
        promptAddCustomLink();
    }

    const float rowH = 40.f;
    const float rowGap = 4.f;
    const float listTop = leftCard.y + 30.f;
    const float listBottom = addLinkBtn.y - 6.f;
    Rect listRect(leftCard.x, listTop, leftCard.w, (std::max)(0.f, listBottom - listTop));
    dl().pushClip(listRect);
    for (int i = 0; i < (int)products.size(); ++i) {
        Rect r(leftCard.x + 8.f, listTop + i * (rowH + rowGap), leftCard.w - 16.f, rowH);
        if (r.b() < listTop - 10.f || r.y > listBottom + 10.f) continue;
        gfx::Image* icon = nullptr;
        if (products[i].kind == ProductKind::CustomLink) {
            const auto& link = m_customLinks[products[i].index];
            if (link.icon.valid()) icon = const_cast<gfx::Image*>(&link.icon);
        } else if (products[i].kind == ProductKind::BuiltinPlaceholder) {
            const auto& sw = kExtraSoftware[products[i].index];
            if (sw.iconKey && _stricmp(sw.iconKey, "amalgam") == 0 && m_assets.amalgam.valid())
                icon = &m_assets.amalgam;
            else if (sw.iconKey && _stricmp(sw.iconKey, "logo") == 0 && m_assets.framework.valid())
                icon = &m_assets.framework;
        } else if (products[i].kind == ProductKind::BuiltinAstral) {
            if (m_assets.framework.valid()) icon = &m_assets.framework;
        }
        const std::string rowId = "product.row." + std::to_string(i);
        if (gameRow(rowId.c_str(), r, icon, products[i].name.c_str(), m_selectedProduct == i))
            m_selectedProduct = i;
    }
    dl().popClip();

    // ---- Right column: brand + launch ----
    const float rx = panel.x + leftCard.r() + 16.f;
    const float rw = panel.r() - rx - 14.f;
    const float ry = top + 8.f;
    const float rh = panel.b() - 8.f - ry;
    Rect right(rx, ry, rw, rh);

    const float stagger = core::easeOutCubic(anim(id("product.stagger"), 0, 1.f, 7.f));
    const float dy = (1.f - stagger) * 10.f;

    // Brand mark + name.
    float markS = 34.f;
    gfx::Image* markImg = &m_assets.framework;
    if (sel.kind == ProductKind::CustomLink) {
        const auto& link = m_customLinks[sel.index];
        if (link.icon.valid()) markImg = const_cast<gfx::Image*>(&link.icon);
    } else if (sel.kind == ProductKind::BuiltinPlaceholder) {
        const auto& sw = kExtraSoftware[sel.index];
        if (sw.iconKey && _stricmp(sw.iconKey, "amalgam") == 0 && m_assets.amalgam.valid())
            markImg = &m_assets.amalgam;
    }
    const float markAspect = markImg && markImg->valid() ? markImg->aspect() : 1.f;
    Rect markBox(right.x, right.y + dy, markS * markAspect, markS);
    logoMark(markImg, markBox, alpha * stagger);

    Rect nameBox(markBox.r() + 10.f, right.y + dy - 3.f, right.r() - markBox.r() - 86.f, 20.f);
    ui::textShadow(fonts().title, nameBox, sel.name.c_str(), t.text.alpha(alpha),
                   AlignH::Left, AlignV::Middle, 0.3f, 0.6f, 1.f);

    // Status pill + build line
    Rect pill(right.x, nameBox.b() + 20.f + dy, 96.f, 20.f);
    statusPill(pill, status.empty() && !onlined ? XorStr("unknown").str() : status, alpha);

    Rect buildBox(pill.r() + 10.f, pill.y, right.r() - pill.r() - 10.f, pill.h);
    std::string buildText = "Build " + (version.empty() ? Auth::ClientVersion() : version);
    if (!Auth::BuildId().empty()) buildText += "  #" + Auth::BuildId();
    ui::text(fonts().body, buildBox, buildText.c_str(), Col::hex(0xFFFFFF, 0.55f * alpha), AlignH::Right, AlignV::Middle);

    // Sign out link
    if (onlined || auth == AuthState::Guest) {
        Rect outRect(right.r() - 64.f, markBox.center().y - 8.f, 64.f, 16.f);
        const uint32_t outId = id("product.logout");
        if (clicked(outId, outRect)) {
            if (onlined) DiscordOAuth::Logout();
            std::lock_guard<std::mutex> lock(m_authMutex);
            m_auth = AuthState::Login;
            m_authError.clear();
            m_discordSession = {};
            m_user.clear();
        }
        const bool outOver = hovered(outId, outRect);
        const float outT = anim(outId, 0, outOver ? 1.f : 0.f, 14.f);
        ui::text(fonts().body, outRect, onlined ? "Sign out" : "Exit guest", t.focus.alpha((0.5f + 0.5f * outT) * alpha), AlignH::Right,
                 AlignV::Middle);
    }

    // Short description
    Rect descBox(right.x, pill.b() + 14.f + dy, right.w, 16.f);
    const std::string desc = sel.desc;
    const size_t nl = desc.find('\n');
    const std::string line1 = nl == std::string::npos ? desc : desc.substr(0, nl);
    ui::text(fonts().body, descBox, line1.c_str(), Col::hex(0xFFFFFF, 0.52f * alpha), AlignH::Left, AlignV::Middle);
    if (nl != std::string::npos && nl + 1 < desc.size())
        ui::text(fonts().body, Rect(right.x, descBox.y + 16.f, right.w, 16.f), desc.substr(nl + 1).c_str(),
                 Col::hex(0xFFFFFF, 0.52f * alpha), AlignH::Left, AlignV::Middle);

    // Version pill
    Rect devBox(right.x, descBox.y + 36.f, 92.f, 18.f);
    dl().rect(devBox, t.focus.alpha(0.12f * alpha), 9.f);
    dl().border(devBox.shrink(0.5f), t.focus.alpha(0.32f * alpha), 1.f, 8.5f);
    ui::text(fonts().body, devBox, sel.version.c_str(), t.focus.alpha(0.92f * alpha),
             AlignH::Center, AlignV::Middle);

    // Status / note line
    Rect noteBox(right.x, devBox.b() + 10.f, right.w, 16.f);
    if (m_customLinkStatusT > 0.f) {
        m_customLinkStatusT = (std::max)(0.f, m_customLinkStatusT - g().dt);
        ui::text(fonts().body, noteBox, m_customLinkStatus.c_str(), Col(1.f, 0.78f, 0.45f, alpha), AlignH::Left, AlignV::Middle);
    } else if (!m_changelog.empty()) {
        std::string line = m_changelog;
        const auto nl2 = line.find('\n');
        if (nl2 != std::string::npos) line = line.substr(0, nl2);
        ui::text(fonts().body, noteBox, line.c_str(), Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);
    }

    // ---- Add Custom Link form (inline) ----
    if (m_showAddLink) {
        const float fy = noteBox.b() + 8.f;
        ui::text(fonts().body, Rect(right.x, fy, right.w, 14.f), "ADD CUSTOM LINK", Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);

        Rect nameRect(right.x, fy + 18.f, right.w, 24.f);
        Rect iconRect(right.x, nameRect.b() + 6.f, right.w - 74.f, 24.f);
        Rect iconPick(Rect(right.r() - 68.f, iconRect.y, 68.f, 24.f));
        Rect avx2Rect(right.x, iconRect.b() + 6.f, right.w, 24.f);
        Rect sseRect(right.x, avx2Rect.b() + 6.f, right.w, 24.f);
        const float dllW = (right.w - 6.f) * 0.5f;
        Rect dllAvx2Rect(right.x, sseRect.b() + 6.f, dllW, 24.f);
        Rect dllSseRect(dllAvx2Rect.r() + 6.f, sseRect.b() + 6.f, right.r() - dllAvx2Rect.r() - 6.f, 24.f);
        Rect saveRect(right.x, dllAvx2Rect.b() + 8.f, (right.w - 8.f) * 0.5f, 26.f);
        Rect cancelRect(saveRect.r() + 8.f, saveRect.y, right.r() - saveRect.r() - 8.f, 26.f);

        textField("addlink.name", nameRect, m_newLinkName, "Name", false);
        textField("addlink.icon", iconRect, m_newLinkIcon, "Icon image path (optional)", false);
        if (button("addlink.pickicon", iconPick, "Pick")) {
            const std::wstring picked = Utils::PickOpenFileDialog(L"Select icon image", L"Images\0*.png;*.jpg;*.jpeg;*.bmp;*.ico\0All Files\0*.*\0\0", L"png");
            if (!picked.empty()) m_newLinkIcon = WStringToUtf8(picked);
        }
        textField("addlink.avx2", avx2Rect, m_newLinkAvx2, "AVX2 download URL (or single URL)", false);
        textField("addlink.sse", sseRect, m_newLinkSse, "SSE download URL (optional)", false);
        textField("addlink.dllavx2", dllAvx2Rect, m_newLinkDllNameAvx2, "AVX2 ZIP DLL name", false);
        textField("addlink.dllsse", dllSseRect, m_newLinkDllNameSse, "SSE ZIP DLL name", false);

        // Test status
        std::string testMsg;
        bool testing = m_testingLink.load();
        {
            std::lock_guard<std::mutex> lock(m_testMutex);
            testMsg = m_testResult;
        }
        if (testing) testMsg = "Testing download...";
        if (!testMsg.empty()) {
            ui::text(fonts().body, Rect(right.x, saveRect.b() + 6.f, right.w, 14.f), testMsg.c_str(),
                     m_testOk ? Col(0.45f, 0.90f, 0.55f, alpha) : Col(1.f, 0.72f, 0.45f, alpha),
                     AlignH::Left, AlignV::Middle);
        }

        if (button("addlink.save", saveRect, testing ? "Testing..." : "Test & Save") && !testing) {
            const std::string name = m_newLinkName.empty() ? "Custom Link" : m_newLinkName;
            const std::string avx2 = m_newLinkAvx2;
            const std::string sse = m_newLinkSse;
            const std::string icon = m_newLinkIcon;
            const std::string dllNameAvx2 = m_newLinkDllNameAvx2;
            const std::string dllNameSse = m_newLinkDllNameSse;
            const std::string dllFallback = !dllNameAvx2.empty() ? dllNameAvx2 : dllNameSse;
            if (avx2.empty() && sse.empty()) {
                std::lock_guard<std::mutex> lock(m_testMutex);
                m_testResult = "Enter at least one download URL.";
                m_testOk = false;
            } else {
                m_testingLink = true;
                if (m_testThread.joinable()) m_testThread.join();
                m_testThread = std::thread([this, name, icon, avx2, sse, dllNameAvx2, dllNameSse, dllFallback]() {
                    auto testUrl = [&](const std::string& url, const std::string& dllName) -> bool {
                        if (url.empty()) return true;
                        const std::wstring w(url.begin(), url.end());
                        try {
                            Binary b = Web::DownloadFile(w);
                            if (b.size() < 0x1000) return false;
                            // If it's a ZIP, make sure we can extract a DLL (named if provided).
                            if (b.size() >= sizeof(IMAGE_DOS_HEADER)) {
                                const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(b.data());
                                if (dos->e_magic == 0x4B50) {
                                    b = Zip::UnpackFile(b, dllName);
                                }
                            }
                            return b.size() >= 0x1000;
                        } catch (...) { return false; }
                    };
                    const bool okAvx2 = testUrl(avx2, dllNameAvx2.empty() ? dllFallback : dllNameAvx2);
                    const bool okSse = testUrl(sse, dllNameSse.empty() ? dllFallback : dllNameSse);
                    const bool ok = okAvx2 && okSse && (!avx2.empty() || !sse.empty());
                    {
                        std::lock_guard<std::mutex> lock(m_testMutex);
                        m_testOk = ok;
                        if (!okAvx2) m_testResult = "AVX2 URL download/extract test failed.";
                        else if (!okSse) m_testResult = "SSE URL download/extract test failed.";
                        else m_testResult = "Download test passed. Saved.";
                    }
                    if (ok) {
                        std::lock_guard<std::mutex> lock(m_testMutex);
                        m_pendingName = name;
                        m_pendingIcon = icon;
                        m_pendingAvx2 = avx2;
                        m_pendingSse = sse;
                        m_pendingDllName = dllFallback;
                        m_pendingDllNameAvx2 = dllNameAvx2.empty() ? dllFallback : dllNameAvx2;
                        m_pendingDllNameSse = dllNameSse.empty() ? dllFallback : dllNameSse;
                        m_testResult = "OK_SAVED";
                    }
                    m_testingLink = false;
                });
            }
        }
        if (button("addlink.cancel", cancelRect, "Cancel")) {
            m_showAddLink = false;
        }

        // Apply saved link result from test thread.
        {
            std::lock_guard<std::mutex> lock(m_testMutex);
            if (m_testResult == "OK_SAVED") {
                CustomLink link;
                link.name = m_pendingName.empty() ? "Custom Link" : m_pendingName;
                link.iconPath = m_pendingIcon;
                link.avx2Url = m_pendingAvx2;
                link.sseUrl = m_pendingSse;
                link.dllName = m_pendingDllName;
                link.dllNameAvx2 = m_pendingDllNameAvx2;
                link.dllNameSse = m_pendingDllNameSse;
                m_customLinks.push_back(link);
                saveCustomLinks();
                m_showAddLink = false;
                m_testResult = "Custom link saved.";
                m_testOk = true;
                m_customLinkStatus = "Custom link saved.";
                m_customLinkStatusT = 3.f;
            }
        }

        return; // Don't draw the normal secure-mode/launch controls while form is open.
    }

    // ---- Release mode / Secure mode ----
    const float labelW = 84.f;
    const float optH = 24.f;
    const float optGap = 6.f;
    const float rowsX = right.x + labelW + 8.f;
    const float rowsW = right.r() - rowsX;
    const Col rowLabelCol = Col::hex(0xFFFFFF, 0.42f * alpha);

    // CPU type selector (AVX2/SSE) - shown for AstralMod and for entries that provide both URLs.
    bool showCpuType = false;
    bool showFreetype = false;
    if (sel.kind == ProductKind::BuiltinAstral) { showCpuType = true; showFreetype = false; }
    if (sel.kind == ProductKind::CustomLink) {
        const auto& l = m_customLinks[sel.index];
        showCpuType = !l.avx2Url.empty() && !l.sseUrl.empty();
        showFreetype = (!l.avx2FreetypeUrl.empty() || !l.sseFreetypeUrl.empty());
    }
    if (sel.kind == ProductKind::BuiltinPlaceholder) {
        const auto& s = kExtraSoftware[sel.index];
        showCpuType = s.hasCpuTypes;
        showFreetype = s.hasFreetype;
    }

    float nextY = noteBox.b() + 14.f;
    if (showCpuType || showFreetype) {
        ui::text(fonts().body, Rect(right.x, nextY, right.w, 12.f), "RELEASE MODE",
                 Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);
        nextY += 20.f;

        if (showCpuType) {
            Rect cpuRowActual(rowsX, nextY, rowsW, optH);
            ui::text(fonts().body, Rect(right.x, cpuRowActual.y, labelW, optH), "CPU TYPE", rowLabelCol,
                     AlignH::Right, AlignV::Middle);
            static const char* kCpuLabels[2] = { "AVX2", "SSE" };
            const int cpu = choiceRow("product.cpu", cpuRowActual, kCpuLabels, 2, m_cpuType, nullptr, alpha);
            if (cpu >= 0 && cpu != m_cpuType) {
                m_cpuType = cpu;
                Utils::SetSettingDWord("CpuType", (DWORD)m_cpuType);
            }
            nextY = cpuRowActual.b() + optGap;
        }

        if (showFreetype) {
            Rect ftRow(rowsX, nextY, rowsW, optH);
            ui::text(fonts().body, Rect(right.x, ftRow.y, labelW, optH), "FREETYPE", rowLabelCol,
                     AlignH::Right, AlignV::Middle);
            static const char* kFtLabels[2] = { "False", "True" };
            const int ftSel = m_freetype ? 1 : 0;
            const int ft = choiceRow("product.freetype", ftRow, kFtLabels, 2, ftSel, nullptr, alpha);
            if (ft >= 0) {
                const bool newFt = (ft == 1);
                if (newFt != m_freetype) {
                    m_freetype = newFt;
                    Utils::SetSettingDWord("FreeType", m_freetype ? 1u : 0u);
                }
            }
            nextY = ftRow.b() + optGap;
        }

        nextY += 4.f;
    }

    ui::text(fonts().body, Rect(right.x, nextY, right.w, 12.f), "SECURE MODE",
             Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);
    nextY += 12.f;

    Rect vacRowActual(rowsX, nextY, rowsW, optH);
    Rect loadRowActual(rowsX, vacRowActual.b() + optGap, rowsW, optH);
    Rect mapRowActual(rowsX, loadRowActual.b() + optGap, rowsW, optH);
    Rect cloakRowActual(rowsX, mapRowActual.b() + optGap, rowsW, optH);

    ui::text(fonts().body, Rect(right.x, vacRowActual.y, labelW, optH), "VAC STATE", rowLabelCol,
             AlignH::Right, AlignV::Middle);
    ui::text(fonts().body, Rect(right.x, loadRowActual.y, labelW, optH), "LOADING", rowLabelCol,
             AlignH::Right, AlignV::Middle);

    static const char* kVacLabels[3] = { "Unsafe", "Auto", "Safe" };
    const Col vacAccents[3] = { Col::hex(0xFF5A5A), t.focus, Col::hex(0x4ADE80) };
    const int vac = choiceRow("product.vac", vacRowActual, kVacLabels, 3, m_vacMode, vacAccents, alpha);
    if (vac >= 0 && vac != m_vacMode) {
        m_vacMode = vac;
        persistSecureMode();
    }

    static const char* kLoadLabels[6] = { "LoadLib", "Manual", "LdrLoad", "NtCreate", "Hijack", "APC" };
    const int load = choiceRow("product.load", loadRowActual, kLoadLabels, 6, m_loadMethod, nullptr, alpha);
    if (load >= 0 && load != m_loadMethod) {
        m_loadMethod = load;
        persistSecureMode();
    }

    const bool isManual = (m_loadMethod == (int)LoadMethod::ManualMap);
    const float mapT = anim(id("product.mapopts"), 0, isManual ? 1.f : 0.f, 12.f);
    if (mapT > 0.004f) {
        const float gap = 4.f;
        const float slideY = (1.f - mapT) * 6.f;

        // ManualMap suboption (Standard/Ultra), PE scramble and opt-in static TLS.
        ui::text(fonts().body, Rect(right.x, mapRowActual.y, labelW, optH), "MAP/EVASION",
                 Col::hex(0xFFFFFF, 0.42f * alpha * mapT), AlignH::Right, AlignV::Middle);

        auto drawToggle = [&](const char* widName, const char* label, bool* value, const Rect& r) {
            Rect box(r.x, r.y + slideY, r.w, r.h);
            const uint32_t wid = id(widName);
            const bool over = hovered(wid, box);
            if (clicked(wid, box)) { *value = !*value; persistSecureMode(); }
            const float hoverT = core::easeOutCubic(anim(wid, 0, over ? 1.f : 0.f, 15.f));
            const float selT = core::easeOutCubic(anim(wid, 2, *value ? 1.f : 0.f, 18.f));
            const float glow = (std::max)(hoverT, selT);
            const Col accent = *value ? t.focus : Col::hex(0x777777);
            dl().rect(box, Col::hex(0x141414, 0.72f * alpha * mapT), 7.f);
            if (selT > 0.004f) dl().gradientHMasked(box, accent.alpha(0.14f * selT * alpha * mapT), accent.alpha(0.30f * selT * alpha * mapT), box, 7.f);
            dl().border(box.shrink(0.5f), accent.alpha((0.10f + 0.45f * hoverT + 0.40f * selT) * alpha * mapT), 1.f, 6.5f);
            ui::text(fonts().body, box, label, t.text.alpha((0.55f + 0.45f * glow) * alpha * mapT), AlignH::Center, AlignV::Middle);
        };

        const float mapW = mapRowActual.w * 0.40f;
        const float togW = (mapRowActual.w - mapW - gap * 2.f) * 0.5f;
        static const char* kMapLabels[2] = { "Standard", "Ultra" };
        const int mapSel = choiceRow("product.mapmode",
            Rect(mapRowActual.x, mapRowActual.y + slideY, mapW, optH),
            kMapLabels, 2, m_mapMode, nullptr, mapT);
        if (mapSel >= 0 && mapSel != m_mapMode) {
            m_mapMode = mapSel;
            persistSecureMode();
        }

        drawToggle("product.cloak.scramble", "Scramble",
                   &m_scramblePe, Rect(mapRowActual.x + mapW + gap, mapRowActual.y, togW, optH));
        drawToggle("product.mm.statictls", "StaticTLS",
                   &m_staticTls, Rect(mapRowActual.x + mapW + gap * 2.f + togW, mapRowActual.y, togW, optH));

        // Cloaking toggles. ErasePE and FakePE are mutually exclusive header
        // treatments: enabling one disables the other (FakePE overlays ntdll's
        // header, ErasePE zeroes it). Both off leaves the original header.
        ui::text(fonts().body, Rect(right.x, cloakRowActual.y, labelW, optH), "CLOAK",
                 Col::hex(0xFFFFFF, 0.42f * alpha * mapT), AlignH::Right, AlignV::Middle);
        const float optW = (cloakRowActual.w - gap * 3.f) / 4.f;
        struct Toggle { const char* name; const char* label; bool* v; };
        Toggle toggles[4] = {
            { "product.cloak.erase", "ErasePE", &m_cloakErasePe },
            { "product.cloak.fakepe", "FakePE", &m_cloakFakePe },
            { "product.cloak.hidemod", "HideMod", &m_cloakHideModule },
            { "product.cloak.hidethread", "HideThread", &m_cloakHideThread },
        };
        for (int i = 0; i < 4; ++i) {
            const bool before = *toggles[i].v;
            drawToggle(toggles[i].name, toggles[i].label, toggles[i].v,
                       Rect(cloakRowActual.x + i * (optW + gap), cloakRowActual.y, optW, optH));
            if (*toggles[i].v != before && *toggles[i].v) {
                if (i == 0) m_cloakFakePe = false;   // ErasePE on -> FakePE off
                else if (i == 1) m_cloakErasePe = false; // FakePE on -> ErasePE off
                persistSecureMode();
            }
        }
    }

    // Bottom info
    const std::string who = onlined ? "Signed in as " + user :
        auth == AuthState::Guest ? "Guest: " + user : "Offline mode - using bundled build";
    const std::string updated = "Updated " + std::string(buildStamp());
    ui::text(fonts().body, Rect(right.x, right.b() - 80.f, right.w, 14.f), who.c_str(),
             Col::hex(0xFFFFFF, 0.42f * alpha), AlignH::Left, AlignV::Middle);
    ui::text(fonts().body, Rect(right.x, right.b() - 66.f, right.w, 14.f), updated.c_str(),
             Col::hex(0xFFFFFF, 0.30f * alpha), AlignH::Left, AlignV::Middle);

    // Sidecar folder hint (small).
    {
        std::string folderHint = m_sidecarFolder.empty() ? "Sidecar folder: (not set)" : "Sidecar folder: configured";
        ui::text(fonts().body, Rect(right.x, right.b() - 52.f, right.w, 14.f), folderHint.c_str(),
                 Col::hex(0xFFFFFF, 0.24f * alpha), AlignH::Left, AlignV::Middle);
    }

    Rect launchBtn(right.x, right.b() - 34.f, right.w, 30.f);
    if (button("product.launch", launchBtn, "Secure Launch")) launch();
}

void App::screenStatus(const Rect& panel, float alpha) {
    if (alpha <= 0.004f) return;
    Theme& t = theme();

    Rect content(panel.x, panel.y + kBarHeight, panel.w, panel.h - kBarHeight);

    const Stage stage = m_inject.stage();
    const float bgAlpha = stage == Stage::Done ? alpha * 0.75f : alpha;

    dl().gradientVMasked(content, Col::hex(0x1A1A1A, 0.55f * bgAlpha), Col::hex(0x1A1A1A, 0.94f * bgAlpha), panel,
                         t.radius);

    const float cycle = 1.15f;
    const float phase = std::fmod(g().time, cycle) / cycle;
    const float beat = 0.5f - 0.5f * std::cos(phase * core::kPi * 2.f);

    const float rise = core::easeOutCubic(anim(id("logo.rise"), 0, 1.f, 5.5f));
    gfx::Image* mark = m_assets.tf2Hero.valid() ? &m_assets.tf2Hero : &m_assets.logo;
    const float markAspect = mark->valid() ? mark->aspect() : 1.f;
    const float markW = content.w * 0.62f * (1.f + beat * 0.038f);
    const float markH = markW / markAspect;
    Rect markBox(content.center().x - markW * 0.5f, content.y + content.h * 0.33f - markH * 0.5f + (1.f - rise) * 8.f,
                 markW, markH);
    logoMark(mark, markBox, bgAlpha * rise * (0.86f + beat * 0.14f));

    // Orbiting sparks keyed to the current stage (extra animation while waiting).
    const float spin = g().time * 0.6f;
    for (int i = 0; i < 6; ++i) {
        const float a = spin + i * core::kPi / 3.f;
        const float rr = markW * (0.52f + 0.05f * std::sin(g().time * 1.8f + i * 1.3f));
        const Vec2 p(markBox.center().x + std::cos(a) * rr, markBox.center().y + std::sin(a) * rr);
        dl().star(p, 1.6f + 0.7f * (0.5f + 0.5f * std::sin(g().time * 3.f + i * 2.f)), 0.85f,
                  Col::hex(0xD0D0D0, 0.5f * bgAlpha));
    }

    const char* label = stageLabel(stage, m_inject.errorText());
    if (label && *label) {
        Rect textBox(content.x + 10.f, markBox.b() + 10.f, content.w - 20.f, 18.f);
        const Col labelCol = stage == Stage::Failed ? Col(1.f, 0.55f, 0.52f, bgAlpha) : t.text.alpha(bgAlpha);
        ui::textShadow(fonts().body, textBox, label, labelCol, AlignH::Center, AlignV::Top, 0.2f, 0.5f, 1.f);
    }

    const float lineW = 96.f;
    const float lineAlpha = stage == Stage::Done ? bgAlpha * (1.f - (m_doneT / 1.2f)) : bgAlpha;
    if (lineAlpha > 0.004f) {
        Rect lineBox(std::floor(content.center().x - lineW * 0.5f), std::floor(content.b() - 24.f), lineW, 4.f);
        loadingLine(lineBox, phase, g().time, lineAlpha);
    }
}

void App::frame(float dt) {
    if (!m_bootDone) {
        m_boot += dt;
        if (m_boot >= kSplashDuration) m_bootDone = true;
    }
    m_openT = core::clamp01(m_openT + dt / 0.26f);
    m_fadeIn = core::easeOutCubic(m_openT);

    // The main window holds completely still while the splash loads; its
    // entrance only begins the moment loading finishes - the same instant the
    // splash animates out.
    if (m_bootDone) m_winT = core::clamp01(m_winT + dt / 0.32f);

    if (m_closing) {
        m_closeT = core::clamp01(m_closeT + dt / 0.19f);
        m_fade = 1.f - m_closeT * m_closeT;
    }
    m_inject.update(dt);
    Music::Update();
    Theme& t = theme();

    if (m_inject.done() && !m_doneClosing) {
        m_doneT += dt;
        // Only Astral needs the profile-bridge handshake wait.
        const bool bridgeDone = m_waitForProfileBridge ? ProfileBridge::Delivered() : true;
        const float maxWait = m_waitForProfileBridge ? 15.0f : 1.5f;
        if ((bridgeDone && m_doneT >= 0.6f) || m_doneT >= maxWait) {
            m_doneClosing = true;
            m_closing = true;
        }
    }

    // Mirror launch status into Discord rich presence when it changes, and
    // drive the situational soundtrack from the same stage transitions.
    const Stage cur = m_inject.stage();
    if (cur != m_lastStage) {
        m_lastStage = cur;
        const char* label = stageLabel(cur, m_inject.errorText());
        Log::Info("App: stage -> {:d} ({})", static_cast<int>(cur), label ? label : "?");
        if (label && *label) {
            DiscordRpc::Update(label, XorStr("AstralMod Loader").str(), "logo", XorStr("AstralMod").str());
        }

        switch (cur) {
        case Stage::WaitingForSteam:
        case Stage::EnablingBypass:
            // The same looping track just keeps playing.
            Music::PlayLaunch();
            break;
        case Stage::WaitingForGame:
            // Polling for TF2 within the inject window; music keeps playing.
            Music::PlayInject();
            break;
        case Stage::WaitingForClient:
        case Stage::Loading:
            // Client main menu loading; the loop continues.
            Music::PlayLaunch();
            break;
        default:
            break;
        }
    }

    // Reloading a crashed/frozen game is handled inside the loader thread
    // (up to 3 fresh-process attempts), so there is no timeout here: the
    // loader stays open until the thread reports Done or Failed.
    AuthState auth;
    {
        std::lock_guard<std::mutex> lock(m_authMutex);
        auth = m_auth;
    }

    const bool status = m_inject.active();

    // The single music loop starts the exact moment loading finishes - in sync
    // with the main window animating into view - and plays until the loader
    // exits. It is not tied to any particular screen (offline mode has no
    // login), so this is the safest single point.
    if (m_bootDone && !m_musicStarted) {
        m_musicStarted = true;
        Log::Info("App: loading finished - starting music");
        Music::PlayInit();
    }

    m_bootBlend = anim(id("boot.blend"), 0, m_bootDone ? 0.f : 1.f, 12.f);
    m_statusBlend = anim(id("status.blend"), 0, status ? 1.f : 0.f, 10.f);

    if (!m_bootDone) {
        m_target.width = 390.f;
        m_target.height = 208.f;
    } else if (status) {
        m_target.width = 484.f;
        m_target.height = 307.f;
    } else if (auth == AuthState::Login || auth == AuthState::Busy) {
        m_target.width = 510.f;
        m_target.height = 343.f;
    } else {
        // Software select: about half the user's resolution (also acts as max).
        const float screenW = static_cast<float>(GetSystemMetrics(SM_CXSCREEN));
        const float screenH = static_cast<float>(GetSystemMetrics(SM_CYSCREEN));
        const float targetW = (std::max)(640.f, screenW * 0.5f);
        const float targetH = (std::max)(480.f, screenH * 0.5f);
        m_target.width = (std::min)(targetW, g().width - 40.f);
        m_target.height = (std::min)(targetH, g().height - 40.f);
    }

    if (!m_sizeInit) {
        m_curW = m_target.width;
        m_curH = m_target.height;
        m_sizeInit = true;
    }
    core::spring(m_curW, m_velW, m_target.width, 260.f, 30.f, dt);
    core::spring(m_curH, m_velH, m_target.height, 260.f, 30.f, dt);

    const float scale = (1.f - m_closeT * 0.05f) * core::lerp(0.88f, 1.f, core::easeOutCubic(m_winT));
    const float pw = std::floor(m_curW * scale);
    const float ph = std::floor(m_curH * scale);
    Rect panel(std::floor((g().width - pw) * 0.5f), std::floor((g().height - ph) * 0.5f), pw, ph);
    m_panel = panel;

    // While loading, ONLY the splash floats: no liquid, no panel, no title
    // bar, no close button - the main window is not part of the scene yet.
    // The instant loading completes (bootBlend starts decaying) the window
    // materialises beneath the splash, which zooms up and fades away over it.
    const float win = 1.f - m_bootBlend;
    if (win > 0.004f) {
        // Liquid background tinted by the selected software, dimmed with a single
        // 0,0,0,200 layer so the GUI stays readable over it. Confined to the menu
        // itself (tracking its animated size), not the full window, so the area
        // around it stays clear. Colors ease toward a newly selected palette.
        {
            const LiquidPalette target = liquidPalette(m_selectedProduct);
            if (!m_bgInit) {
                m_bgA = target.a;
                m_bgB = target.b;
                m_rainbowMix = target.rainbow ? 1.f : 0.f;
                m_bgInit = true;
            }
            m_bgA.r = core::approach(m_bgA.r, target.a.r, kPaletteSpeed, dt);
            m_bgA.g = core::approach(m_bgA.g, target.a.g, kPaletteSpeed, dt);
            m_bgA.b = core::approach(m_bgA.b, target.a.b, kPaletteSpeed, dt);
            m_bgB.r = core::approach(m_bgB.r, target.b.r, kPaletteSpeed, dt);
            m_bgB.g = core::approach(m_bgB.g, target.b.g, kPaletteSpeed, dt);
            m_bgB.b = core::approach(m_bgB.b, target.b.b, kPaletteSpeed, dt);
            m_rainbowMix = core::approach(m_rainbowMix, target.rainbow ? 1.f : 0.f, kPaletteSpeed, dt);

            const Rect bg = panel.expand(0.75f);
            dl().liquid(bg, m_bgA, m_bgB, m_rainbowMix, win, t.radius);
            dl().rect(bg, Col(0.f, 0.f, 0.f, 200.f / 255.f * win), t.radius, 0.f);
        }

        dl().shadow(panel.shrink(3.f), Col(0.f, 0.f, 0.f, 0.44f * win), 28.f, t.radius, Vec2(0.f, 9.f));

        dl().rect(panel, t.body.alpha(0.62f * win), t.radius);

        const float content = 1.f - m_bootBlend;
        if (status) {
            screenStatus(panel, content * m_statusBlend);
        } else if (auth == AuthState::Login || auth == AuthState::Busy) {
            screenLogin(panel, content);
        } else {
            screenProduct(panel, content);
        }

        titleBar(panel, kBarHeight, XorStr("Framework Unified Loader").c_str(), g().time, &m_assets.banner, win);

        Rect muteBtn(panel.r() - 56.f, panel.y + kBarHeight * 0.5f - 11.f, 22.f, 22.f);
        if (muteButton("chrome.mute", muteBtn, m_musicMuted)) {
            m_musicMuted = !m_musicMuted;
            Music::SetMuted(m_musicMuted);
            if (!m_musicMuted && m_bootDone && !m_musicStarted) {
                Music::PlayInit();
                m_musicStarted = true;
            }
        }

        Rect closeBtn(panel.r() - 30.f, panel.y + kBarHeight * 0.5f - 11.f, 22.f, 22.f);
        if (closeButton("chrome.close", closeBtn) && !m_closing) m_closing = true;
    }

    // The splash is the last thing drawn: fully present during loading, then
    // zooms/slides/fades out on top of the freshly-revealed window.
    screenSplash(m_bootBlend);
}

}
