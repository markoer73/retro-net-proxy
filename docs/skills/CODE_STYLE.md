# Retro Net Proxy C++20 & Swift Code Style

- **Standard C++20 Only:** Strictly portable C++20 (`CMAKE_CXX_EXTENSIONS OFF`). Compile warning-free across Apple Clang (arm64 + x86_64), GCC/Clang on Linux (x86_64 + ARM64), MSVC (Windows x86_64 + Schannel), and MinGW-w64 (Windows cross-compile).
- **Formatting:** 2-space indentation, K&R braces on the same line, `lower_snake_case` filenames.
- **Headers & Include Guards:**
  - Use `.hpp` for all C++ headers; keep `.h` strictly for C ABI headers (`include/standalone/c_api.h`).
  - Use `#ifndef` / `#define` / `#endif` include guards (never `#pragma once`).
  - Start every `.cpp`, `.hpp`, `.h`, and `.swift` file with the standard Marco Ermini Apache 2.0 license comment.
- **OS Portability:**
  - Guard POSIX vs. WinSock2 headers cleanly (`#ifdef _WIN32`). Never assume `<sys/socket.h>`, `<arpa/inet.h>`, or `<sys/time.h>` exist on Windows.
  - Keep the 13 shared core files (`include/umnet/*`, `src/umnet/*`, `png_loader.*`) free of standalone daemon globals so they compile cleanly both here and inside `c64ermu`.
- **C ABI Stability (`include/standalone/c_api.h`):** Keep exported `extern "C"` functions explicit, null-safe, and free of C++ exceptions crossing the Swift boundary.
