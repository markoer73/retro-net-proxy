# Retro Net Proxy Repository Best Practices & Agent Guide

This document is the canonical specification of repository rules, C++20/Swift architecture invariants, network security discipline, TDD workflow, `c64ermu` core parity rules, and commit conventions for all AI assistants (Antigravity, Gemini, Claude, Codex/OpenAI, OpenCode, Cline) and human contributors working on **`retro-net-proxy`**.

> [!IMPORTANT]
> All agent entrypoints (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CODEX.md`, `.clinerules`, `.cursorrules`) are unified symlinks to this file.

---

## 0. Mandatory Pre-Flight Protocol & Iron Laws

1. **Gate 1 — Multi-Agent & Conversation Isolation:** Inspect `git status`, `docs/TASK_QUEUE.md`, and `docs/TASK_LOG.md`. Never modify, stage, or commit files owned by another conversation/agent. Record your active task as `\[<AGENT>-WIP YYYY-MM-DD HH:MM TZ\]` before coding.
2. **Gate 2 — The Iron Law of Architecture (`NO CODE WITHOUT READING ARCHITECTURE FIRST`):** Read [`docs/skills/ARCHITECTURE.md`](docs/skills/ARCHITECTURE.md) before modifying code. Enforce:
   - **13-File Shared Core Parity with `c64ermu`:** The 13 shared C++20 engine files (`include/umnet/*`, `src/umnet/*`, `include/utils_helpers/png_loader.hpp`, `src/utils_helpers/png_loader.cpp`) must stay byte-for-byte identical with sibling `../c64ermu` (verified via `./build.sh sync-check`; synced via `./build.sh sync`).
   - **Clean-Room Apache 2.0 Only:** Zero GPL/LGPL/AGPL dependencies (only Apache 2.0 / BSD-3 / MIT / Zlib / Curl-license components). Never bundle copyrighted Commodore ROMs or media.
   - **Cross-Platform Portability:** Core & daemon code must compile cleanly across macOS Universal2 (arm64 + x86_64), Linux (x86_64 + ARM64), and Windows x86_64 (MSVC + Schannel and MinGW-w64 + mbedTLS).
   - **SHA-256 Git Repository:** This repository uses Git's SHA-256 object format (`extensions.objectformat = sha256`). Every GitHub Actions workflow MUST set `GIT_DEFAULT_HASH: sha256` before `actions/checkout`.
3. **Gate 3 — TDD, Blast Radius & Threat Modeling (`NO PRODUCTION CODE WITHOUT A FAILING TEST FIRST`):**
   - Read [`docs/skills/TEST-DRIVEN-DEVELOPMENT.md`](docs/skills/TEST-DRIVEN-DEVELOPMENT.md) and [`docs/skills/NETWORK-SECURITY-PROGRAMMING.md`](docs/skills/NETWORK-SECURITY-PROGRAMMING.md).
   - Because `retro-net-proxy` parses untrusted HTTP/HTML/CSS/JS/image/CNP/UDP traffic and relays outbound network requests on the user's host, **every** parser, policy, TLS, JS sandbox, image decoder, CNP, or discovery change MUST run the STRIDE Threat-Modeling Step FIRST (`docs/skills/THREAT_SECURITY_MODEL.md`); the abuse case is the **first RED test**.
   - 2-Tier Verification: Tier 1 standalone zero-emulator CTest suite (`./build.sh test` / `ctest --test-dir build --output-on-failure`) + Tier 2 `c64ermu` parity & live emulator integration (`./build.sh sync-check`).
   - Concrete security findings become `RBP-xxx` entries in [`docs/RISK-REGISTER.md`](docs/RISK-REGISTER.md) with fixes filed in [`docs/TASK_QUEUE.md`](docs/TASK_QUEUE.md).
4. **Gate 4 — The Iron Law of Marcommit (`NEVER AUTO-COMMIT WITHOUT EXPLICIT USER INSTRUCTION`):**
   - Leave working-tree changes uncommitted until explicitly asked (`marcommit` / commit).
   - Follow [`docs/skills/COMMIT_GUIDELINES.md`](docs/skills/COMMIT_GUIDELINES.md): stage explicit file paths only, run `./build.sh test` and `./build.sh sync-check`, lint all touched `.md` files with `markdownlint-cli2` (`0` issues), escape square brackets (`\[...\]`) on status badges, update `docs/TASK_LOG.md` (and `TASK_QUEUE.md`/`TASK_LEFT_SUMMARY.md` when applicable), and include both `Signed-off-by:` (DCO 1.1) and the mandatory `Co-authored-by:` trailer.

---

## 1. Coding Standards (`docs/skills/CODE_STYLE.md`)

- **Standard C++20 Only:** Strict portable C++20 (`CMAKE_CXX_EXTENSIONS OFF`) with zero compiler-specific extensions in shared core code.
- **Formatting & Headers:** 2-space indentation, K&R braces, `lower_snake_case` filenames, `.hpp` for C++ headers (`.h` strictly for C ABI headers like `include/standalone/c_api.h`).
- **License & Include Guards:** Every `.cpp`, `.hpp`, `.h`, and `.swift` file starts with the Apache 2.0 header and uses `#ifndef` / `#define` include guards (never `#pragma once`).
- **Safe-by-Default Networking:** Bind loopback (`127.0.0.1`) by default, require explicit `--client-allow <cidr>` for LAN clients, enforce SSRF/private-IP destination blocking (`DestinationPolicy`), and verify TLS certificates by default.

---

## 2. Deep-Dive Reference Index

- [README.md](README.md) — Standalone usage, CLI flags, macOS Menu Bar app, and build targets
- [CONTRIBUTING.md](CONTRIBUTING.md) — Wave 0 contribution scope, Apache 2.0 clean-room rules, and DCO 1.1
- [docs/skills/ARCHITECTURE.md](docs/skills/ARCHITECTURE.md) — Subsystem boundaries, 13-file `c64ermu` parity contract & multi-OS builds
- [docs/skills/TEST-DRIVEN-DEVELOPMENT.md](docs/skills/TEST-DRIVEN-DEVELOPMENT.md) — 2-tier hybrid CTest + `c64ermu` TDD workflow
- [docs/skills/NETWORK-SECURITY-PROGRAMMING.md](docs/skills/NETWORK-SECURITY-PROGRAMMING.md) — SSRF, TLS, JS sandbox, image decoder, CNP & UDP discovery hardening rules
- [docs/skills/THREAT_SECURITY_MODEL.md](docs/skills/THREAT_SECURITY_MODEL.md) — Retro Net Proxy Threat Register (`RTM-001..RTM-007`)
- [docs/skills/CODE_STYLE.md](docs/skills/CODE_STYLE.md) — C++20 / C ABI / SwiftUI portability & header conventions
- [docs/skills/COMMIT_GUIDELINES.md](docs/skills/COMMIT_GUIDELINES.md) — `marcommit` checklist & DCO rules
