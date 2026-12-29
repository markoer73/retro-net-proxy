# Test-Driven Development (TDD) for Retro Net Proxy

## The Iron Law

```text
NO PRODUCTION CODE WITHOUT A FAILING TEST FIRST
```

## 2-Tier Hybrid Verification Stack

1. **Tier 1 — Fast Standalone Zero-Emulator CTest Suite (this repo):**
   - Built with standard C++20 + CMake (zero emulator or ROM dependencies):
     - `test_retro_net_proxy` — Standalone `ProxyServer` HTTP/HTTPS/LAN/SSRF/header tests
     - `test_proxy_engine` — Core `umnet::RetroNetProxy` HTML/CSS/image/UA/cookie simplification tests
     - `test_retro_js_engine` — Tier-1 hydration & Tier-2 sandboxed JS + DOM-Lite tests
     - `test_cnp_and_discovery` — Clean-room `CnpServer` framing/SSRF & `ProxyDiscovery` (`BSRP1`) tests
   - Focused single-target loop:

     ```sh
     cmake --build build --target test_proxy_engine && ctest --test-dir build -R test_proxy_engine --output-on-failure
     ```

   - Full Tier 1 verification:

     ```sh
     ./build.sh test
     ```

2. **Tier 2 — `c64ermu` Core Parity & Live Emulator Integration (sibling `../c64ermu`):**
   - Verify 13/13 shared core files match `c64ermu` byte-for-byte:

     ```sh
     ./build.sh sync-check
     ```

   - When shared core files change and are synced with `../c64ermu`, run targeted `c64ermu` tests (`test_retro_net_proxy`, `test_retro_js_engine`, `test_cnp_server`, `test_proxy_discovery`) to verify live SLIRP/SLIP/Hayes/BreadSurf/C64 OS integration.

## Mandatory Cycle

1. **Threat-Modeling Step (Mandatory for Network/Parser/Policy Changes):** Name touched trust boundaries in [`THREAT_SECURITY_MODEL.md`](THREAT_SECURITY_MODEL.md), run STRIDE, and make the abuse case the **first RED test**.
2. **RED:** Write the minimal failing test in `tests/test_<module>.cpp` and observe it fail for the expected reason.
3. **GREEN:** Write minimal portable C++20 code to make the test pass.
4. **REFACTOR & PARITY:** Clean up while keeping `./build.sh test` and `./build.sh sync-check` green.
