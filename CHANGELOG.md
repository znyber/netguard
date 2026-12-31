# Changelog

Newest first. The section for a version is used as the GitHub release notes (and is shown in NetGuard's *Updates* tab).
Format: `## [x.y.z] - date`, then bullet lists.

## [1.2.2] - 2026-12-31
### Fixed
- **Auto-updater redirect bug**: fixed `"redirect without Location header"` when downloading from GitHub Releases. Signed GitHub CDN redirect URLs exceed the previous 700-char buffer, causing `WinHttpQueryHeaders` to fail with `ERROR_INSUFFICIENT_BUFFER`. The updater now queries the exact header size dynamically and supports URLs up to 2048 chars.

## [1.2.1] - 2026-12-31
### Changed
- **Match by app name only**: added a **"Match by app name only"** toggle in the *Applications* tab (enabled by default). Rules now save as `app=Discord.exe` instead of a full versioned path so apps that update into new folders (Discord, Chrome, VS Code, Electron apps) keep matching without duplicate rules.

## [1.2.0] - 2026-12-31
### Added
- **Proxy monitoring graph**: live traffic graph in the *Proxies* tab (all proxies combined or a single proxy), plus **Active** connection counts and live **Up / Down** rates in the proxy table.
- **Live proxy accounting**: bytes are now flushed every ~250 ms while a connection is still open instead of only after the connection closes.
- **Proxy history API**: new `GET /api/proxyhistory?i=<idx>` endpoint (`i=-1` returns the total across all proxies).
- **GitHub auto-update**: checks `znyber/netguard` releases via WinHTTP, supports `notify` / `auto` / `off` modes (`global ... update=`), verifies SHA-256 checksum against the release asset digest when published, checks Authenticode signature status, and runs the installer silently.
- **Updates tab & tray notices**: new *Updates* tab in the web GUI with release notes, download progress, and install button; update banner in the header; tray balloon notification and *Check for updates...* / *Update available...* menu item.
- **Single-source versioning**: `src/version.h` now drives the C binary, `build-installer.bat`, `installer/netguard.iss`, and `release.ps1`.

## [1.1.1] - 2026-12-18
### Added
- **Proxifier-style proxy routing**: SOCKS5 (with optional user/pass), SOCKS4/4a, HTTP CONNECT, proxy chains, and the *Proxies* tab.
- **Release tooling**: `release.ps1` and updated Inno Setup installer (`NetGuard-Setup-1.1.1.exe`).
