---
name: test-driven-development
description: "Use before writing production code in retro-net-proxy: enforces STRIDE abuse-case-first TDD with Tier 1 standalone CTest verification (`./build.sh test`) and Tier 2 c64ermu 13-file parity verification (`./build.sh sync-check`)."
---

# Test-Driven Development (TDD) for Retro Net Proxy

See [`../../../docs/skills/TEST-DRIVEN-DEVELOPMENT.md`](../../../docs/skills/TEST-DRIVEN-DEVELOPMENT.md) for the full 2-tier hybrid verification workflow.

## The Iron Law

```text
NO PRODUCTION CODE WITHOUT A FAILING TEST FIRST
```

1. **Threat-Modeling Step First:** For any HTTP/HTML/CSS/JS parser, image decoder, `DestinationPolicy` / SSRF check, TLS/certificate path, CNP frame handler, UDP `BSRP1` discovery handler, or C ABI / Swift bridge, run STRIDE against [`../../../docs/skills/THREAT_SECURITY_MODEL.md`](../../../docs/skills/THREAT_SECURITY_MODEL.md) and write the abuse case as the **first RED test**.
2. **RED:** Write the minimal failing test in `tests/test_<module>.cpp` and run `cmake --build build --target <target> && ctest --test-dir build -R <target> --output-on-failure` to observe the expected failure.
3. **GREEN:** Implement minimal portable C++20 (`CMAKE_CXX_EXTENSIONS OFF`) to pass the focused test and full Tier 1 suite (`./build.sh test`).
4. **PARITY & REFACTOR:** If any of the 13 shared `umnet::` / `png_loader` core files changed, verify sibling parity (`./build.sh sync-check`, or sync with `../c64ermu` and verify Tier 2 emulator tests when authorized) while keeping all tests green.
