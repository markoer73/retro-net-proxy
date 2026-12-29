# Retro Net Proxy Architecture Guide

## Core Invariants

1. **Two-Layer Separation (Shared Engine vs. Standalone Daemon/UI):**
   - **Shared Core (`include/umnet/`, `src/umnet/`, `include/utils_helpers/png_loader.hpp`, `src/utils_helpers/png_loader.cpp`):** Pure C++20 protocol engines with zero OS socket-loop or UI dependencies:
     - `umnet::RetroNetProxy` — HTTP-to-HTTPS upgrading, Mobile/Desktop/BreadSurf UA switching, HTML5/CSS simplification, Koala/Hi-Res/Sprite/ASCII/PETSCII image transcoding, cookie/header rewriting, and BreadSurf hardware-module negotiation.
     - `umnet::RetroJsEngine` — Clean-room Tier-1 zero-JS hydration (`<noscript>`, JSON-LD, `__NEXT_DATA__`) and sandboxed Tier-2 JS + DOM-Lite interpreter with policy-checked `fetch()`.
     - `umnet::CnpServer` — Clean-room Commodore Network Protocol (CNP) server for C64 OS and BreadSurf CNP sessions (multiplexed outbound TCP streams, zero raw UDP tunneling).
     - `umnet::ProxyDiscovery` — `BSRP1` UDP auto-discovery responder (default UDP port `6408`, loopback-isolated when daemon binds `127.0.0.1`, CIDR-gated + rate-limited when LAN-bound).
     - `umnet::DestinationPolicy` & `IpAddress` — Fail-closed SSRF / private-network / DNS-rebinding destination filter and CIDR allow/deny engine.
     - `png_loader` — Clean-room image decode wrapper (libwebpdecoder BSD-3, stb_image MIT/PD, NanoSVG Zlib; zero GPL codecs).
   - **Standalone Host Runtime (`include/standalone/`, `src/standalone/`, `macos_app/`):**
     - `ProxyServer` (`proxy_server.cpp`) — Cross-platform TCP HTTP/HTTPS/CNP listener + UDP discovery loop (`127.0.0.1:8080` default; explicit `--client-allow` for LAN).
     - `tls_shim.cpp` — Pluggable HTTPS client bridge (libcurl + OS trust store / Schannel / mbedTLS).
     - `c_api.h` / `c_api.cpp` — Flat C ABI consumed by `macos_app/RetroNetProxyApp.swift` (macOS Universal2 SwiftUI Menu Bar app).
2. **13-File Parity Contract with `c64ermu`:**
   - The 13 shared core files stay byte-for-byte identical between `retro-net-proxy` and `c64ermu` so real-hardware users (BreadSurf, C64 OS, VICE, Ultimate 64) get the exact same rendering, JS, CNP, and security behavior as `c64ermu`'s in-process proxy.
   - Verify anytime with `./build.sh sync-check`; mirror canonical updates with `./build.sh sync` (resolves `$C64ERMU_ROOT` or sibling `../c64ermu`).
3. **Zero GPL & Clean-Room Apache 2.0:**
   - Strictly Apache 2.0 / BSD-3 / MIT / Zlib / Curl-license dependencies so `retro-net-proxy` can be notarized for macOS, shipped on the Mac App Store, and embedded inside `c64ermu` across Apple App Store, Google Play, and Steam.
4. **SHA-256 Git Repository:**
   - Repository uses Git SHA-256 object format (`extensions.objectformat = sha256`). CI workflows (`.github/workflows/build.yml`) must set `GIT_DEFAULT_HASH: sha256` at workflow scope.
