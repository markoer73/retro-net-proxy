# Network Security Programming for Retro Net Proxy

`retro-net-proxy` sits on the user's host network translating untrusted Internet content for 8-bit retro clients (Commodore 64/128, BreadSurf, C64 OS, Contiki) and relaying outbound TCP/HTTP/HTTPS/CNP connections. Both **client requests** and **upstream server responses** are untrusted input.

## Core Rules (No Exceptions)

1. **SSRF & DNS Rebinding Defense (`DestinationPolicy`):**
   - Block loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges (`10/8`, `172.16/12`, `192.168/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64/10`), and IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1`) by default unless explicitly permitted via `--net-allow <cidr>`.
   - Validate resolved IP addresses **after** DNS resolution and re-check every HTTP `3xx` redirect hop before connecting.
2. **Loopback-By-Default & Client Admission Control:**
   - Default listen address is `127.0.0.1` (loopback only).
   - LAN binds (`0.0.0.0` or LAN IP) must enforce explicit `--client-allow <cidr>` rules for HTTP, CNP, and UDP `BSRP1` discovery.
3. **UDP `BSRP1` Discovery Hardening:**
   - When listening on `127.0.0.1`, answer `BSRP1?` probes strictly from `127.0.0.1` so LAN hosts cannot enumerate local services.
   - Enforce strict probe length/format validation, `--client-allow` checks on LAN, and rate-limiting (`<= 8` replies/second) to prevent UDP amplification.
4. **TLS Verification & Header Hygiene:**
   - Always verify upstream TLS certificates against the OS trust store (plus optional `--cacert <pem>`). Never persist insecure TLS overrides.
   - Reject `\r`, `\n`, `\0`, and control bytes in request targets, hostnames, ports, and headers (zero CRLF header smuggling).
5. **Bounded Parsers, Image Decoders & Tier-2 JS Sandbox:**
   - Cap incoming HTTP headers, request/response bodies, redirect counts, HTML nesting depth, CSS rule counts, and decoded image dimensions/pixel counts before allocation.
   - `RetroJsEngine` must enforce strict step/instruction budgets, memory caps, zero host filesystem/shell access, and `DestinationPolicy`-checked `fetch()` calls.
6. **CNP Multiplex Hardening:**
   - Strictly bound concurrent CNP virtual ports, payload frame lengths, hostname lengths, and per-session output buffers; reject malformed frames cleanly without leaking memory or crashing.
   - CNP carries outbound TCP only — never tunnel raw UDP or unrestricted host sockets.
