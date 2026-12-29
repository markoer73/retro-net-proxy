# Retro Net Proxy Threat & Security Model

This document maintains the threat register for **`retro-net-proxy`**. Concrete audit findings and remediation tracking live in [`../RISK-REGISTER.md`](../RISK-REGISTER.md) (`RBP-xxx`) and [`../TASK_QUEUE.md`](../TASK_QUEUE.md).

## Trust Boundaries

| Boundary | Untrusted Input | Protected Asset |
| --- | --- | --- |
| `LAN / Retro Client -> ProxyServer / CnpServer / BSRP1` | Raw TCP HTTP requests, CNP frames, UDP `BSRP1?` packets | Host LAN, loopback services, CPU/RAM/socket exhaustion |
| `ProxyServer -> Upstream Internet` | Client-supplied URLs, hostnames, ports, HTTP `3xx` redirects, JS `fetch()` targets | Internal RFC 1918 / loopback / cloud metadata endpoints (SSRF & DNS rebinding) |
| `Upstream Internet -> HTML/CSS/JS/Image Parsers` | Malicious HTML, deeply nested CSS, adversarial JS, crafted PNG/JPEG/WebP/SVG images | Host process memory safety, CPU budget, retro client display/buffer integrity |
| `C++ Core -> macOS SwiftUI Menu Bar App & Release Packaging` | C ABI structs/strings, code-signing entitlements, GitHub Actions CI artifacts | macOS App Sandbox / notarization integrity, supply-chain reproducibility |

## Consolidated Threat Register (`RTM-001..RTM-007`)

| Threat ID | Summary | Scope | Priority | Primary Controls & Evidence |
| --- | --- | --- | --- | --- |
| `RTM-001` | SSRF & DNS rebinding to loopback, RFC 1918, link-local, or IPv4-mapped IPv6 targets (via HTTP, redirects, CNP, or JS `fetch`) | `DestinationPolicy`, `IpAddress`, `ProxyServer`, `CnpServer`, `RetroJsEngine` | critical | Default deny private/loopback/link-local ranges, post-DNS IP checks, per-hop redirect validation, explicit `--net-allow` override (`test_retro_net_proxy`, `test_cnp_and_discovery`) |
| `RTM-002` | HTTP request/header smuggling & CRLF injection from retro clients or upstream redirects | `ProxyServer`, `RetroNetProxy` | high | Reject `\r`/`\n`/`\0` and control chars in URLs/headers/hosts, strict Content-Length and header size limits (`test_retro_net_proxy`, `test_proxy_engine`) |
| `RTM-003` | Tier-2 JS sandbox escape, infinite loop DoS, or memory exhaustion from hostile web pages | `RetroJsEngine` | high | Clean-room bounded interpreter (instruction, recursion, heap & DOM node caps), zero host filesystem/exec bindings, policy-gated `fetch()` (`test_retro_js_engine`) |
| `RTM-004` | Image decoder memory exhaustion or OOB read from malformed PNG/JPEG/WebP/SVG payloads (decompression bombs) | `png_loader`, `RetroNetProxy` | high | Strict compressed byte cap, dimension & total pixel bounds before decode, clean-room BSD-3/MIT/Zlib decoders only (`test_proxy_engine`) |
| `RTM-005` | CNP frame spoofing, oversized packet DoS, or unauthorized port/host tunneling | `CnpServer`, `ProxyServer` | high | Bounded frame/port/buffer caps, strict hostname validation + `DestinationPolicy` gate, outbound TCP only (`test_cnp_and_discovery`) |
| `RTM-006` | UDP `BSRP1` discovery amplification or LAN disclosure of a loopback-only proxy | `ProxyDiscovery` | medium | Loopback-only responder drops non-`127.0.0.1` probes, LAN mode enforces `--client-allow` CIDR + `<= 8/s` rate cap (`test_cnp_and_discovery`) |
| `RTM-007` | Upstream TLS downgrade/MITM or supply-chain tampering in multi-OS release artifacts | `tls_shim`, `macos_app/`, `.github/workflows/build.yml` | high | Verified OS-trust-store TLS by default, non-persistent insecure flag, hardened runtime / App Store entitlements, `SHA256SUMS.txt` manifests, SHA-256 Git CI |
