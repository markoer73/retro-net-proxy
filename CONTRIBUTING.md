# Contributing to Retro Net Proxy

Thank you for helping improve **`retro-net-proxy`**!

## Current Contribution Scope (Wave 0)

During the initial Wave 0 release, `retro-net-proxy` focuses on stability, security hardening, and multi-OS packaging:

- **Accepted PRs:** Bug fixes, SSRF/TLS/parser security fixes, website HTML/CSS/JS compatibility fixes, macOS/Linux/Windows packaging improvements, and documentation fixes.
- **C64/C128/GEOS browser client (`BreadSurf`):** Please open client-side browser PRs and issues in [markoer73/breadsurf](https://github.com/markoer73/breadsurf).
- **Shared Core Parity:** If your PR modifies any of the 13 shared `umnet::` / `png_loader` core files, verify `./build.sh test` passes and note that core changes are mirrored with `c64ermu` (`./build.sh sync-check`).

## Clean-Room & Licensing Requirements (Mandatory)

Every pull request must be **100% original work** compatible with the **Apache License 2.0**:

- **Zero copyleft code:** Do **not** submit GPL, LGPL, or AGPL code or dependencies.
- **Zero copyrighted ROMs or proprietary assets:** Do **not** include copyrighted Commodore ROMs, media, or third-party proprietary code.

## Developer Certificate of Origin (DCO 1.1)

By contributing, you certify that you have the right to submit your work under the project's license by signing off every commit with `git commit -s`, which appends:

```text
Signed-off-by: Your Name <your.email@example.com>
```

### DCO 1.1 Text

> By making a contribution to this project, I certify that:
>
> (a) The contribution was created in whole or in part by me and I have the right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my knowledge, is covered under an appropriate open source license and I have the right under that license to submit that work with modifications, whether created in whole or in part by me, under the same open source license (unless I am permitted to submit under a different license), as indicated in the file; or
>
> (c) The contribution was provided directly to me by some other person who certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are public and that a record of the contribution (including all personal information I submit with it, including my signature) is maintained indefinitely and may be redistributed consistent with this project or the open source license(s) involved.

## Pull Request Checklist

- Keep changes minimal and scoped to a single bug, security fix, or packaging improvement.
- Add or update CTest unit & abuse-case tests in `tests/` and verify `./build.sh test` passes cleanly.
- Verify no new compiler warnings or `markdownlint-cli2` errors are introduced.
