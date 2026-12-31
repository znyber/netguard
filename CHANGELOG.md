# Changelog

Newest first. The section for a version is used as the GitHub release notes (and is shown in NetGuard's *Updates* tab).
Format: `## [x.y.z] - date`, then bullet lists.

## [1.2.5] - 2026-12-31
### Added
- **Sortable Traffic table**: click any column header (**Seen**, **App**, **Remote**, **Proto**, **Sent**, **Received**, **Drops**, **Status**, **Rule**) to sort ascending/descending (remembered in the browser), and active quick-filter button highlighting.

## [1.2.4] - 2026-12-31
### Fixed
- **Service crash on start (`WinDivertOpen failed (87)`)**: fixed invalid WinDivert filter syntax introduced in v1.2.3. WinDivert's filter parser rejects `!(...)` negation around parenthesized expressions; replaced with `(!udp or (...))` and `(!tcp or (...))`. Verified all 64 filter combinations with `WinDivertHelperCompileFilter`.

## [1.2.3] - 2026-12-31
### Added
- **Traffic tab (per-destination tracking)**: tracks recent remote destinations (`app + IP + proto + port`) via `GET /api/conns` with quick filters for **`svchost.exe`**, **`powershell.exe`**, **`cmd.exe`**, and **Blocked only**.
- **One-click Allow / Proxy / Block per destination**: create narrow rules for just one IP:port of `svchost.exe`, `powershell.exe`, or `cmd.exe` instead of unblocking the entire app.

### Fixed
- **Multi-interface DHCP / DNS / ICMP**: enabled built-in default items (`sys-dhcp`, `sys-dhcpv6`, `sys-dns`, `sys-icmp`, `sys-icmpv6`) are now bypassed directly in the WinDivert kernel filter in enforcing mode, preventing DHCP/DNS disruptions across multiple NICs (`ether1`, `ether2`, `wifi0`) and virtual interfaces. Also enabled default whitelist matching for local/loopback DNS.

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
