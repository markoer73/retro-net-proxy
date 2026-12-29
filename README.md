# Retro Net Proxy (`retro-net-proxy`)

A standalone, clean-room **Apache 2.0** multi-protocol network proxy — **HTTP/HTTPS, TCP, UDP (`BSRP1`) auto-discovery, and clean-room C64 OS Commodore Network Protocol (CNP)** — spun out of `c64ermu` for **real Commodore 64/128 hardware**, Ultimate 64, VICE, BreadSurf 64/128, C64 OS, Contiki `WEBBROWSER`, and other retro networking software.

## When Do You Need Standalone `retro-net-proxy`?

- **Using `c64ermu` only?** **You do NOT need to install this.** The exact same Retro Net Proxy & C64 OS CNP engine is already built directly into `c64ermu`.
- **Using real Commodore hardware, Ultimate 64, or another emulator (VICE)?** **Install this on any Mac, Windows PC, Linux PC, or Raspberry Pi on your home network** (using prebuilt binaries from [c64ermu.com/breadsurf](https://c64ermu.com/breadsurf) / [GitHub Releases](https://github.com/markoer73/retro-net-proxy/releases) or building from source). It enhances **BreadSurf**, **C64 OS**, Contiki, and other retro network software with verified HTTPS, Mobile HTML/CSS/Tier-2 JS lowering, CIELAB PETSCII/ASCII images, and local CNP.
- **Using BOTH `c64ermu` AND another device/emulator on the same computer?** **Both run together cleanly on the same Mac, Windows, or Linux machine** with zero port conflicts (`c64ermu`'s built-in proxy runs in-process without binding a host TCP port).

## Local & LAN Auto-Discovery (`BSRP1` over UDP `6408`)

`retro-net-proxy` runs a lightweight, rate-limited (`<= 8 replies/s`) UDP auto-discovery responder on port **`6408`** (customizable with `--discover-port <port>`, disabled with `--no-discover`) so `c64ermu` (`./c64ermu --discover-proxy`), BreadSurf, C64 OS tools, and third-party retro software can find running proxies automatically:

- **Loopback Privacy:** When bound to `127.0.0.1`, discovery binds strictly to `127.0.0.1:6408` (visible only on the same machine, never on the LAN).
- **LAN ACL Enforcement:** When bound to a LAN IP, discovery probes from peers outside `--client-allow` are dropped silently.
- **Open Wire Format (6502-friendly ASCII):**
  - Probe (`6..64 B`): `BSRP1?` or `BSRP1? <1..16 hex nonce>` sent to `127.0.0.1:6408` or `255.255.255.255:6408`.
  - Reply (`<= 256 B`, unicast to sender): `BSRP1! v=1 http=<port> cnp=<0|port> caps=<csv> name=<label> nonce=<nonce>` (clients MUST use the authentic UDP `recvfrom` source IP, never any claimed payload IP).

## Supported Operating Systems & Prebuilt Release Targets

All release targets produce self-contained binaries with zero third-party runtime DLLs/shared libraries:

| Target | Archive | Architecture & OS Compatibility | TLS / Root CA Backend |
| :--- | :--- | :--- | :--- |
| `macos` *(Notarized App DMG)* | `Retro-Net-Proxy-macos-universal.dmg` | macOS 13+ Universal2 SwiftUI Menu Bar App + embedded CLI (Developer ID signed, Apple-notarized & stapled) | Apple system `/usr/lib/libcurl` + macOS Keychain |
| `macos --app-store` *(MAS PKG)* | `Retro-Net-Proxy-AppStore.pkg` | macOS 13+ Universal2 sandboxed Mac App Store package (`com.c64ermu.retronetproxy`) | Apple system `/usr/lib/libcurl` + macOS Keychain |
| `macos` *(Notarized CLI)* | `Retro-Net-Proxy-CLI-macos-universal.dmg` / `.zip` / `.tar.gz` | macOS 11+ Universal2 CLI (`arm64` + `x86_64`, Developer ID signed, Apple-notarized & stapled) | Apple system `/usr/lib/libcurl` + macOS Keychain |
| `windows` | `retro-net-proxy-windows-x86_64.zip` | Windows 10 / 11 64-bit (`retro-net-proxy.exe`) | Static `libcurl` + Windows native Schannel & Root CA Store |
| `linux-x86_64` | `retro-net-proxy-linux-x86_64.tar.gz` | Linux x86\_64 (glibc 2.35+; Debian 12+, Ubuntu 22.04+, Fedora, Arch) | Static `libcurl` + `mbedTLS 3.6.8` + distro CA auto-detect |
| `linux-arm64` | `retro-net-proxy-linux-arm64.tar.gz` | Linux ARM64 (Raspberry Pi 4/5/Zero 2 W 64-bit OS & ARM64 servers) | Static `libcurl` + `mbedTLS 3.6.8` + distro CA auto-detect |
| `linux-armv7` | `retro-net-proxy-linux-armv7.tar.gz` | Linux ARMv7hf (Raspberry Pi 2/3/Zero 2 W 32-bit OS) | Static `libcurl` + `mbedTLS 3.6.8` + distro CA auto-detect |

## Building With Standalone `./build.sh`

This repository ships with its own self-contained `./build.sh` (works standalone anywhere, and automatically detects a sibling `../c64ermu` checkout for core parity checks):

```sh
# Local native build + unit/security tests (default)
./build.sh

# Build all 5 OS release archives + SHA256SUMS.txt into ./dist/
./build.sh all

# Build all OS releases + Apple Developer ID sign/notarize macOS CLI & SwiftUI App DMGs + Mac App Store .pkg
./build.sh all -nz --app-store

# macOS Universal2 + Apple-notarized CLI & Menu Bar App DMGs + Mac App Store .pkg only
./build.sh macos -nz --app-store

# Individual cross-OS targets
./build.sh windows
./build.sh linux           # linux-x86_64 + linux-arm64 + linux-armv7 via Docker/OrbStack
./build.sh linux-arm64     # Single Linux architecture
```

From a sibling `c64ermu` checkout (`../c64ermu`), `./scripts/build.sh retro-net-proxy` (local build + tests + parity check) and `./scripts/build.sh retro-net-proxy-releases [-nz]` automatically locate this sibling `../retro-net-proxy` checkout (or `$RETRO_NET_PROXY_DIR`) and delegate directly to `./build.sh`.

GitHub Actions also builds and tests macOS Universal2, Windows x86\_64 (MSVC), Linux x86\_64, and Linux ARM64 automatically via [`.github/workflows/build.yml`](.github/workflows/build.yml).

## Testing Architecture (2-Tier Hybrid Split)

- **Tier 1 — Standalone CTest Suite (this repository, zero emulator dependency):**
  - `test_retro_net_proxy`: CLI parsing, loopback/CIDR ACLs, CA bundle validation, live TCP HTTP/HTTPS & CNP listeners, C ABI lifecycle, and live UDP `BSRP1` auto-discovery.
  - `test_proxy_engine`: SSRF/redirect/forged-token guards, HTML/CSS/mobile UA lowering, Tier-1 JSON-LD hydration, image dimension-bomb guards, CIELAB/Koala/HiRes/Sprite/VDC 640×200 & 640×400 encoders, and cross-host cookie isolation.
  - `test_retro_js_engine`: Tier-2 JS sandbox abuse guards (infinite loop, string bomb, recursion, DOM cap), SSRF `fetch()`/`location.href` blocking, forged `/__c64js/` 404s, and interactive DOM round-trip.
  - `test_cnp_and_discovery`: CNP framing/checksum NAKs, SSRF/socket-cap/offline guards, 256-byte chunked multiplexing, and `BSRP1` wire validation + 8/s rate limiting.
  - Run with `./build.sh test` or `ctest --test-dir build --output-on-failure` (also executed on macOS, Linux x86\_64/ARM64, and Windows MSVC in GitHub Actions).
- **Tier 2 — Full-Stack Emulator Integration (in `c64ermu`):**
  - Live 6510/65816 execution, `HostNetRelay`, `Rs232HayesModemBridge`, BreadSurf/Contiki/C64 OS interop, CFG/CLI/Menu wiring, Apple App Store lock, and Competition Mode stripping remain in `c64ermu`, alongside an optional sibling/env parity check (`scripts/check_retro_net_proxy_parity.py` and `RetroNetProxyTest.EmbeddedCoreMatchesSiblingStandaloneRepoIfPresent`).

## Parity With `c64ermu`

All 13 shared core files (`retro_net_proxy.{hpp,cpp}`, `retro_js_engine.{hpp,cpp}`, `cnp_server.{hpp,cpp}`, `proxy_discovery.{hpp,cpp}`, `destination_policy.hpp`, `ip_address.{hpp,cpp}`, `png_loader.{hpp,cpp}`) are kept **byte-for-byte identical** with `c64ermu`:

```sh
# Check byte-for-byte alignment with a sibling ../c64ermu checkout (or $C64ERMU_ROOT; no-op when absent)
./build.sh sync-check

# Refresh shared core files after updating c64ermu
./build.sh sync
```

## Quick Run Examples

```sh
# Loopback-only (safe default for local VICE / emulator testing)
./build/retro-net-proxy --port 8080

# Serving a real Commodore 64/128 + C64 OS CNP on your home LAN
./build/retro-net-proxy \
  --bind 192.168.1.50 --port 8080 \
  --cnp-port 6400 \
  --client-allow 192.168.1.0/24 \
  --user-agent mobile \
  --js-mode lite \
  --image-mode petscii
```

Pass `-DRETRO_PROXY_VENDOR_CURL=ON` when calling CMake directly to build and statically link vendored `libcurl` (Schannel on Windows, `mbedTLS 3.6.8` on Linux/macOS) without relying on system `libcurl-dev`.

## Security Defaults

- **Loopback-only by default (`127.0.0.1:8080`)**: Binding a LAN address requires explicit `--bind` and prints a startup reminder to configure `--client-allow <cidr>`.
- **SSRF & DNS-Rebinding Hardening**: Every upstream host, redirect hop (max `5`), image URL, and CNP `pt_open` target is validated against `DestinationPolicy` (blocking loopback, link-local/cloud metadata `169.254.169.254`, and private LAN ranges unless explicitly allowed with `--allow <cidr>`) and IP-pinned via `CURLOPT_RESOLVE`.
- **DoS & Method Limits**: Only `GET` and `HEAD` are permitted (`CONNECT` / `POST` rejected); incoming requests are hard-capped at `8192` bytes (`413` on overflow) with `5 s` socket timeouts and a concurrency cap of `8` active workers (`503` on saturation).
