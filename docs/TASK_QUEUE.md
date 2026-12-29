# Retro Net Proxy Task Queue

Active and upcoming work items for `retro-net-proxy`. Mark active tasks as `\[<AGENT>-WIP YYYY-MM-DD HH:MM TZ\]` before editing code, and move completed details to [`TASK_LOG.md`](TASK_LOG.md).

## Active / Queued Tasks

- **macOS Universal2 Notarization & Release Packaging** — Sign, notarize, and publish the macOS Universal2 Menu Bar app (`.dmg` / `.app`) and verify Mac App Store sandbox entitlements (`macos_app/`).
- **CI Maintenance (Node 24 Actions Upgrade)** — Upgrade `.github/workflows/build.yml` actions (`actions/checkout`, `actions/upload-artifact`) to Node 24-native versions and confirm green runs across macOS Universal2, Linux x86_64/ARM64, and Windows x86_64.
- **First Tagged GitHub Release (`v1.0.0` / Wave 0)** — Publish signed/checksummed multi-OS binaries (`SHA256SUMS.txt`) on `github.com/markoer73/retro-net-proxy/releases`.
