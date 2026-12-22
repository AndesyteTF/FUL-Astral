#pragma once
#include <d3d11.h>
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "core/types.h"
#include "app/assets.h"
#include "app/inject.h"
#include "gfx/image.h"
#include "Loader/Auth/DiscordOAuth.h"
#include "LaunchInfo.h"

namespace app {

enum class AuthState : int { Login, Busy, Ready, Offline, Guest };

struct PanelSize {
    float width = 0.f;
    float height = 0.f;
};

constexpr float kTitleBarHeight = 32.f;

class App {
public:
    bool init(ID3D11Device* dev, const LaunchInfo& launchInfo);
    void shutdown();
    void frame(float dt);

    core::Rect panelRect() const { return m_panel; }
    void requestClose() { m_closing = true; }
    bool finished() const { return m_closing && m_closeT >= 1.f; }
    float fadeAlpha() const { return m_fadeIn * m_fade; }
    void autoStart();

    struct CustomLink {
        std::string name;
        std::string iconPath;
        std::string avx2Url;
        std::string sseUrl;
        std::string avx2FreetypeUrl;
        std::string sseFreetypeUrl;
        std::string dllName; // fallback DLL name to extract from ZIP
        std::string dllNameAvx2;
        std::string dllNameSse;
        std::string dllNameAvx2Freetype;
        std::string dllNameSseFreetype;
        gfx::Image icon{};
        bool iconTried = false;
    };

private:
    void screenSplash(float alpha);
    void screenLogin(const core::Rect& panel, float alpha);
    void screenProduct(const core::Rect& panel, float alpha);
    void screenStatus(const core::Rect& panel, float alpha);

    void beginDiscordAuth();
    void discordWorker();
    // void goOffline();  // disabled - offline link removed from the login screen
    void launch();

    // ---- Secure mode (product screen) ----
    // The persisted selections for the VAC state, the loading method and the
    // ManualMap suboption. Indices match the choiceRow widgets:
    //   m_vacMode:    0 = Unsafe (no VAC bypass), 1 = Auto, 2 = Safe (forced)
    //   m_loadMethod: LoadMethod enum (LoadLib/ManualMap/LdrLoadDll/NtCreateThreadEx/ThreadHijack/APC)
    //   m_mapMode:    0 = Standard (remote thread), 1 = Ultra (thread hijack)  [ManualMap only]
    // Cloaking/evasion (applied where supported):
    //   m_cloakErasePe / m_cloakFakePe / m_cloakHideModule / m_cloakHideThread
    //   m_scramblePe / m_staticTls (ManualMap static TLS via ntdll PDB symbols)
    // restoreSecureMode() loads them (launch arguments win over stored values),
    // persistSecureMode() saves them on every change, and applySecureMode()
    // mirrors them into the LaunchInfo right before a launch starts.
    int m_vacMode = 1;
    int m_loadMethod = 1; // LoadMethod::ManualMap
    int m_mapMode = 0;    // 0=Standard, 1=Ultra (thread hijack) - ManualMap only
    bool m_cloakErasePe = true;
    bool m_cloakFakePe = false;
    bool m_cloakHideModule = false;
    bool m_cloakHideThread = false;
    bool m_scramblePe = false;
    bool m_staticTls = false;

    void restoreSecureMode();
    void applySecureMode(LaunchInfo& info) const;
    void persistSecureMode() const;

    void ensureSettingsLoaded();
    void loadSettingsJson();
    void saveSettingsJson() const;
    void loadCustomLinks();
    void saveCustomLinks() const;
    void ensureCustomLinkIcons();
    void promptAddCustomLink();
    void refreshPayloads();

    // Unified product kind for the current selection.
    enum class ProductKind { BuiltinAstral, BuiltinPlaceholder, SidecarDll, CustomLink };
    struct ProductEntry {
        ProductKind kind = ProductKind::BuiltinAstral;
        int index = 0; // index within its kind
        std::string name;
        std::string version;
        std::string desc;
    };
    std::vector<ProductEntry> buildProductList();

    // Selected software index in the unified product list built by screenProduct().
    // 0 = AstralMod (built-in, uses m_cpuType), followed by other built-in
    // placeholders, then sidecar DLLs, then custom links.
    int m_selectedProduct = 0;

    // CPU type for products that support it: 0 = AVX2, 1 = SSE.
    int m_cpuType = 0;
    // FreeType build toggle for products that support it: false = normal, true = freetype.
    bool m_freetype = false;

    // Payload DLLs enumerated once (lazily) from the loader's directory/custom
    // sidecar folder so the product screen and the inject flow agree on indices.
    std::vector<std::wstring> m_payloads;
    bool m_payloadsInit = false;

    // Custom sidecar folder (from %LOCALAPPDATA%/FULAstralLoader/Settings.json).
    std::wstring m_sidecarFolder;
    bool m_settingsLoaded = false;
    bool m_sidecarPrompted = false;

    // Custom link entries (from %LOCALAPPDATA%/FULAstralLoader/Externals.json).
    std::vector<CustomLink> m_customLinks;
    bool m_customLinksLoaded = false;
    std::string m_customLinkStatus;
    float m_customLinkStatusT = 0.f;

    // "Add Custom Link" form state.
    bool m_showAddLink = false;
    std::string m_newLinkName;
    std::string m_newLinkIcon;
    std::string m_newLinkAvx2;
    std::string m_newLinkSse;
    std::string m_newLinkDllName;      // fallback / legacy
    std::string m_newLinkDllNameAvx2;
    std::string m_newLinkDllNameSse;
    std::atomic<bool> m_testingLink{false};
    std::thread m_testThread;
    std::mutex m_testMutex;
    std::string m_testResult;
    bool m_testOk = false;
    std::string m_pendingName;
    std::string m_pendingIcon;
    std::string m_pendingAvx2;
    std::string m_pendingSse;
    std::string m_pendingDllName;
    std::string m_pendingDllNameAvx2;
    std::string m_pendingDllNameSse;

    // Music mute toggle (top bar).
    bool m_musicMuted = false;

    ID3D11Device* m_dev = nullptr;

    // Liquid background state: current colors ease toward the palette of the
    // selected software instead of snapping to it.
    core::Col m_bgA;
    core::Col m_bgB;
    float m_rainbowMix = 0.f;
    bool m_bgInit = false;

    Assets m_assets;
    InjectFlow m_inject;
    const LaunchInfo* m_launchInfo = nullptr;
    LaunchInfo m_launch;

    // Auth state: worker writes under the mutex, frame() reads once per frame.
    std::thread m_loginThread;
    std::mutex m_authMutex;
    AuthState m_auth = AuthState::Login;
    std::string m_authError;
    std::string m_user;
    std::string m_version;
    std::string m_changelog;
    std::string m_status;
    std::string m_expires;

    // Login form state (GUI thread only).
    std::string m_fieldUser;
    std::string m_guestName;

    // Result of the Discord OAuth flow (populated by discordWorker).
    DiscordOAuth::Session m_discordSession;

    // Inject stage used to trigger RPC updates on change.
    Stage m_lastStage = Stage::Idle;
    bool m_rpcBooted = false;
    bool m_waitForProfileBridge = false; // only Astral uses the profile bridge handshake

    // Music: Init.wav is kicked off the moment the login screen appears.
    bool m_musicStarted = false;

    PanelSize m_target;
    core::Rect m_panel;
    float m_curW = 0.f, m_curH = 0.f;
    float m_velW = 0.f, m_velH = 0.f;
    bool m_sizeInit = false;
    float m_boot = 0.f;
    bool m_bootDone = false;
    float m_bootBlend = 1.f;
    float m_statusBlend = 0.f;
    bool m_closing = false;
    float m_closeT = 0.f;
    float m_fade = 1.f;
    float m_fadeIn = 0.f;
    // Panel entrance scale: held at the splash size while loading, only ramps
    // to full size after loading finishes (in sync with the splash exit).
    float m_winT = 0.f;
    float m_openT = 0.f;
    float m_doneT = 0.f;
    bool m_doneClosing = false;
};

// Build stamp of THIS loader: shown as the "last updated" date, since the
// loader is always shipped bundled with the newest build.
const char* buildStamp();

// The exact launch status labels users see during injection.
const char* stageLabel(Stage s, const char* error);

}
