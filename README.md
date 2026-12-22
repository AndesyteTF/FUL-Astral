<div align="center">

<img src="FUL/res/logo.png" alt="FUL Astral logo" width="220">

# FUL Astral (Framework Unified Loader)

A Windows desktop loader for the 64-bit version of Team Fortress 2. Its custom Direct3D 11 interface lets you choose a product and build variant, then follow launch progress.

</div>

## Product catalog

The three built-in entries are **catalog entries**, not three DLLs packaged inside the executable.

| Entry | What the selector offers |
|---|---|
| AstralMod | AVX2 and SSE builds, downloaded from the configured source. |
| AstralMod OFFLINE | AVX2 and SSE builds of the edition without online features. The loader still fetches this edition from a remote source by default. |
| Amalgam | Nightly build archives with AVX2 or SSE and an optional FreeType variant. |

The catalog also lists local DLLs from the executable directory and a configurable sidecar folder, plus saved custom download links. The presence of an entry does not guarantee that its remote build is available.

## Sign-in and launch

- **Discord or guest:** Sign in with Discord, or continue as a guest with an optional display name. Returning users can resume a saved Discord session. The normal login screen does not ask for a Framework password or access key.
- **Launch status:** The loader checks TF2 readiness before loading the selected DLL and monitors the game afterward. Failed checks can trigger a fresh launch attempt. These checks do not certify game stability or VAC safety.
- **Discord integration:** Rich Presence reports loader status. The AstralMod entry also supports handing a display profile to the mod.
- **Music and updates:** The interface plays bundled music (`-silent` mutes it). The updater compares executable build timestamps and can stage a newer loader for replacement on exit.

The source includes an internal manual mapper and Steam/VAC bypass code. The current resource manifest does not embed the Guided Hacking runtime or a fallback product DLL.

![FUL Astral banner](FUL/res/banner.png)

## Source and build

[FUL.sln](./FUL.sln) exposes **Debug**, **Release**, and **Secure** for x64. The [Visual C++ project](./FUL/FUL.vcxproj) selects the **v145** toolset. Secure is the Themida integration configuration; selecting it is not the same as producing a packed executable.

| Source | What it controls |
|---|---|
| [App](./FUL/src/Gui/app/app.cpp) | Login, product catalog, variant selectors and launch status |
| [Windows entry point](./FUL/src/WinMain.cpp) | Command-line parsing, window lifecycle and update checks |
| [Loader](./FUL/src/Loader/Loader.cpp) | Product loading, game monitoring and update staging |
| [Resource manifest](./FUL/FUL.rc) | Assets and binaries actually embedded in the executable |

## Acknowledgements

This loader builds on work that others shared openly. It could not exist
without them:

1. **[Brihon](https://github.com/guidedhacking)** and the Guided Hacking team,
   for the [GuidedHacking Injector](https://github.com/guidedhacking/GuidedHacking-Injector).
2. **[Dopamina.dev](https://hackvshack.net/)** and **bogdanuq**, for the
   original GUI this loader project started with —
   [Astral Loader / Wannabe Framework](https://hackvshack.net/threads/astral-loader-wannabe-framework.13357/).
3. **[Daniel Krupinski](https://github.com/danielkrupinski)**, for
   [VAC-Bypass](https://github.com/danielkrupinski/VAC-Bypass/), ported to
   64-bit for the integrated VACSAFE module.
4. A thank you to the people who got me to finally stop burying what I truly
   am under all the covers and restrictions I had imposed on myself.
5. An extra thank you to those who taught me everything I know now.
6. Roy Jones Jr. for making the [Music](https://www.youtube.com/watch?v=GoCOg8ZzUfg)  
7. Orance-cpp for features from their open source [YAIL](https://github.com/orange-cpp/yail)  
8. plisskien as a large number of features from [BlackBox](https://github.com/plisskien/BlackBox-DLL-Injector) was ported here