---
name: blast-radius
description: "Find what a change in retro-net-proxy could break beyond the diff (c64ermu embedded core parity, macOS SwiftUI C ABI bridge, BreadSurf/C64 OS wire protocols, Windows/Linux builds) and prove the core safety invariant by running real code. Use before important, cross-cutting, or risky changes."
---

# Blast Radius

Find what a change breaks somewhere else before it ships. Use for "blast radius of X", "what could this break", or reviewing a small diff you don't trust yet.

Listing callers is not the job. The job is the breakage `grep` won't show you:

- **13-File Shared Core Parity (`../c64ermu`):** Any signature or behavioral change in `include/umnet/*`, `src/umnet/*`, or `png_loader` also affects `c64ermu`'s in-process SLIRP/SLIP proxy, Certified Competition build guards, and Apple App Store 4+ domain scoping.
- **C ABI Boundary (`include/standalone/c_api.h` -> `macos_app/RetroNetProxyApp.swift`):** Struct layouts, string lifetimes, and thread-safety across C++ and SwiftUI Menu Bar state.
- **Wire Contracts:** BreadSurf (`X-C64ermu-*` headers, `image/x-c64-koala`/`hires`/`sprite`, `audio/x-c64-sidnotes`, `BSRP1` UDP discovery), C64 OS CNP framing, and Contiki HTTP/1.0 compatibility.
- **Multi-OS Backends:** POSIX sockets vs. WinSock2 (`mingw64` + MSVC), Apple SecureTransport/libcurl vs. Schannel vs. mbedTLS.

## Don't Trust Your Own Writeup

Find the one or two facts the change's safety depends on and prove them by running real code:

1. Read the full diff, symbol changes, wire formats, and downstream consumers.
2. Identify the single core safety fact the change depends on.
3. Look where `grep` stops: cross-repo consumers (`../c64ermu`, `../breadsurf`), C ABI callers (`macos_app/`), CI matrix platforms (`.github/workflows/build.yml`), and protocol edge cases.
4. Be honest about each risk (cite real `file:line`) and separate confirmed risks from cleared items.
5. Prove the safety fact by running a targeted CTest binary, `./build.sh sync-check`, or reproduction script and reporting exact observed output.

## What to Hand Back

- **What it does:** Exact behavior change, including non-obvious effects.
- **The one fact it's safe because of:** State it clearly and include the proof output (or mark unproven).
- **Risks:** Each with `file:line`, likelihood, impact, and verification command.
- **Cleared:** Checked surfaces and why they are safe.
- **Before merge:** Cheapest executable test or repro catching the real bug.
