# Retro Net Proxy Task Log

Chronological log of completed tasks for `retro-net-proxy`.

- **\[ANTIGRAVITY-COMPLETED 2026-12-29 11:34 CET\]** - Spin off standalone `retro-net-proxy` repository from `c64ermu` (`6db2a31`), plus SHA-256 Git checkout fix in CI (`8ffdfc7`).
- **\[ANTIGRAVITY-COMPLETED 2026-12-29 15:18 CET\]** - Implement 2-Tier Hybrid Test Split (`5f0bbf6`): added standalone Tier 1 CTest targets (`test_proxy_engine`, `test_retro_js_engine`, `test_cnp_and_discovery`) alongside `test_retro_net_proxy`, wired into `CMakeLists.txt`, `build.sh`, `.github/workflows/build.yml`, and `README.md`. Verified: `ctest` 4/4 PASS, `./build.sh sync-check` 13/13 OK, Linux x86_64/ARM64 & Windows MSVC CI green.
- **\[ANTIGRAVITY-COMPLETED 2026-12-29 21:13 CET\]** - Bootstrap Repository Best Practices, Agent Skills & Security/Task Governance (`REPO_BEST_PRACTICES.md`, unified symlinks `AGENTS.md`/`GEMINI.md`/`CLAUDE.md`/`CODEX.md`/`.clinerules`/`.cursorrules`, `.markdownlint.json`, `CONTRIBUTING.md`, `.agents/skills/{marcommit,test-driven-development,blast-radius}/SKILL.md`, `docs/skills/{ARCHITECTURE,CODE_STYLE,COMMIT_GUIDELINES,NETWORK-SECURITY-PROGRAMMING,TEST-DRIVEN-DEVELOPMENT,THREAT_SECURITY_MODEL}.md`, `docs/{RISK-REGISTER,TASK_QUEUE,TASK_LOG,TASK_LEFT_SUMMARY}.md`). Verified: `markdownlint-cli2` 16/16 (0 issues), `./build.sh test` 4/4 PASS, `./build.sh sync-check` 13/13 OK.
