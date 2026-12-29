#!/usr/bin/env bash
#
# Retro Net Proxy (retro-net-proxy) — Standalone Build, Test, Release & Notarization Script
#
# Copyright (c) 2026, Marco Ermini <marco.ermini.dr@ieee.org>
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Self-contained build & release entrypoint for Retro Net Proxy (HTTP/HTTPS,
# TCP, UDP BSRP1 discovery, and clean-room C64 OS CNP). Works identically inside
# a c64ermu monorepo checkout and when spun off into its own standalone Git repo.

set -euo pipefail

export GIT_TERMINAL_PROMPT=0

case ":${PATH}:" in
    *:/opt/homebrew/bin:*) ;;
    *) [ -d /opt/homebrew/bin ] && PATH="/opt/homebrew/bin:${PATH}" ;;
esac
export PATH

_SOURCE="${BASH_SOURCE[0]}"
while [ -h "$_SOURCE" ]; do
    _DIR="$(cd -P "$(dirname "$_SOURCE")" && pwd)"
    _SOURCE="$(readlink "$_SOURCE")"
    [[ "$_SOURCE" != /* ]] && _SOURCE="$_DIR/$_SOURCE"
done
PROXY_DIR="$(cd -P "$(dirname "$_SOURCE")" && pwd)"
PARENT_DIR="$(cd "$PROXY_DIR/.." && pwd)"
if [ -n "${C64ERMU_ROOT:-}" ]; then
    C64ERMU_ROOT="$C64ERMU_ROOT"
elif [ -f "$PARENT_DIR/c64ermu/include/umnet/retro_net_proxy.hpp" ]; then
    C64ERMU_ROOT="$PARENT_DIR/c64ermu"
elif [ -f "$PARENT_DIR/include/umnet/retro_net_proxy.hpp" ]; then
    C64ERMU_ROOT="$PARENT_DIR"
else
    C64ERMU_ROOT=""
fi
MACOS_APP_DIR="$PROXY_DIR/macos_app"
LICENSE_FILE="$PROXY_DIR/LICENSE"
if [ ! -f "$LICENSE_FILE" ] && [ -n "$C64ERMU_ROOT" ] && [ -f "$C64ERMU_ROOT/LICENSE" ]; then
    LICENSE_FILE="$C64ERMU_ROOT/LICENSE"
fi
MINGW_TOOLCHAIN="$PROXY_DIR/cmake/Toolchains/windows-mingw64.cmake"
if [ ! -f "$MINGW_TOOLCHAIN" ] && [ -n "$C64ERMU_ROOT" ] && [ -f "$C64ERMU_ROOT/cmake/Toolchains/windows-mingw64.cmake" ]; then
    MINGW_TOOLCHAIN="$C64ERMU_ROOT/cmake/Toolchains/windows-mingw64.cmake"
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SHARED_FILES=(
    "include/umnet/retro_net_proxy.hpp"
    "src/umnet/retro_net_proxy.cpp"
    "include/umnet/retro_js_engine.hpp"
    "src/umnet/retro_js_engine.cpp"
    "include/umnet/cnp_server.hpp"
    "src/umnet/cnp_server.cpp"
    "include/umnet/proxy_discovery.hpp"
    "src/umnet/proxy_discovery.cpp"
    "include/umnet/destination_policy.hpp"
    "include/umnet/ip_address.hpp"
    "src/umnet/ip_address.cpp"
    "include/utils_helpers/png_loader.hpp"
    "src/utils_helpers/png_loader.cpp"
)

BUILD_TYPE="Release"
DO_CLEAN=false
DO_SIGN=false
DO_NOTARIZE=false
DO_APP_STORE=false
STAGE_WEB=false
OUT_DIR="$PROXY_DIR/dist"
EXPLICIT_PROFILE=""
RAW_TARGETS=()

print_usage() {
    cat << 'EOF'
Usage: ./build.sh [targets...] [options]

Targets (case-insensitive, repeatable):
  local                Build native retro-net-proxy CLI and run unit/security tests [default]
  test / tests         Build and run full Tier 1 CTest suite (4 standalone targets)
  macos                Build macOS Universal2 CLI + SwiftUI Menu Bar App (.dmg)
                       Add -nz/--notarize to Developer ID sign, notarize & staple
                       Add --app-store to also build sandboxed Mac App Store .pkg
  macos-universal      Alias for macos
  macos-cli            Build macOS Universal2 CLI tarball only (CI/unsigned-friendly)
  windows              Build Windows x86_64 executable (MinGW-w64 + static Schannel libcurl)
  windows-x86_64       Alias for windows
  linux                Build all Linux static targets (linux-x86_64, linux-arm64, linux-armv7)
  linux-x86_64         Build Linux x86_64 (Ubuntu 22.04 glibc 2.35, static curl+mbedTLS)
  linux-arm64          Build Linux ARM64 / Raspberry Pi 4/5 64-bit (static curl+mbedTLS)
  linux-armv7          Build Linux ARMv7hf / Raspberry Pi 2/3 32-bit (static curl+mbedTLS)
  all / releases       Build all release targets (macos, windows, linux-x86_64, linux-arm64, linux-armv7)
  sync                 Sync the 13 shared core files from sibling/parent c64ermu checkout
  sync-check           Verify byte-for-byte parity with sibling/parent c64ermu (no-op when standalone)

Options:
  -r, --release        Build in Release mode (default)
  -d, --debug          Build local/test target in Debug mode
  -c, --clean          Clean target build directories before building
  --sign               Developer ID sign macOS outputs locally without uploading to Apple Notary
  -nz, --notarize      Developer ID sign, submit to Apple Notary Service, and staple macOS DMGs
  --app-store          Build sandboxed Mac App Store .pkg (com.c64ermu.retronetproxy) on macOS
  --keychain-profile   Explicit notarytool keychain profile (default: ASC API key -> c64ermu-notary)
  --out-dir DIR        Output directory for release archives (default: ./dist)
  --stage-web          Copy release archives to $C64ERMU_ROOT/web/site/breadsurf/proxy/ when sibling c64ermu is present
  -h, --help           Show this help message

Examples:
  ./build.sh                               # Native build + run unit/security tests
  ./build.sh all                           # Build all 5 OS release archives + SHA256SUMS.txt
  ./build.sh all -nz --app-store           # Full multi-OS release + Apple-notarized DMGs + MAS .pkg
  ./build.sh macos -nz --app-store         # Apple-notarized macOS CLI & Menu Bar App + MAS .pkg
  ./build.sh windows linux-arm64           # Windows x64 + Raspberry Pi 64-bit only
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -r|--release) BUILD_TYPE="Release"; shift ;;
        -d|--debug) BUILD_TYPE="Debug"; shift ;;
        -c|--clean) DO_CLEAN=true; shift ;;
        --sign) DO_SIGN=true; shift ;;
        -nz|--notarize) DO_SIGN=true; DO_NOTARIZE=true; shift ;;
        --app-store) DO_APP_STORE=true; shift ;;
        --keychain-profile)
            [ $# -ge 2 ] || { echo "ERROR: --keychain-profile requires a value" >&2; exit 2; }
            EXPLICIT_PROFILE="$2"; shift 2 ;;
        --out-dir)
            [ $# -ge 2 ] || { echo "ERROR: --out-dir requires a value" >&2; exit 2; }
            OUT_DIR="$2"; shift 2 ;;
        --stage-web) STAGE_WEB=true; shift ;;
        -h|--help) print_usage; exit 0 ;;
        -*)
            echo -e "${RED}ERROR: Unknown option '$1'${NC}" >&2
            print_usage >&2
            exit 2
            ;;
        *)
            RAW_TARGETS+=("$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')")
            shift
            ;;
    esac
done

if [ ${#RAW_TARGETS[@]} -eq 0 ]; then
    RAW_TARGETS=("local")
fi

TARGETS=()
append_unique_target() {
    local cand="$1"
    local existing
    for existing in "${TARGETS[@]+"${TARGETS[@]}"}"; do
        if [ "$existing" = "$cand" ]; then
            return 0
        fi
    done
    TARGETS+=("$cand")
}

for t in "${RAW_TARGETS[@]}"; do
    case "$t" in
        local|test|tests|macos-cli|sync|sync-check)
            append_unique_target "$t"
            ;;
        macos|macos-universal)
            append_unique_target "macos"
            ;;
        windows|windows-x86_64)
            append_unique_target "windows-x86_64"
            ;;
        linux)
            append_unique_target "linux-x86_64"
            append_unique_target "linux-arm64"
            append_unique_target "linux-armv7"
            ;;
        linux-x86_64|linux-arm64|linux-armv7)
            append_unique_target "$t"
            ;;
        all|releases)
            append_unique_target "macos"
            append_unique_target "windows-x86_64"
            append_unique_target "linux-x86_64"
            append_unique_target "linux-arm64"
            append_unique_target "linux-armv7"
            ;;
        *)
            echo -e "${RED}ERROR: Unknown target '$t'${NC}" >&2
            print_usage >&2
            exit 2
            ;;
    esac
done

cmake_generator_args() {
    if command -v ninja >/dev/null 2>&1; then
        printf '%s\n' "-G" "Ninja"
    fi
}

run_sync() {
    local mode="$1"
    if [ -z "$C64ERMU_ROOT" ] || [ ! -f "$C64ERMU_ROOT/include/umnet/retro_net_proxy.hpp" ]; then
        if [ "$mode" = "check" ]; then
            echo "INFO: Sibling/parent c64ermu repository not detected (standalone checkout); skipping parity check."
            return 0
        else
            echo -e "${RED}ERROR: Cannot sync; c64ermu source not found. Set C64ERMU_ROOT=/path/to/c64ermu.${NC}" >&2
            return 1
        fi
    fi

    if [ "$mode" = "sync" ]; then
        local rel
        for rel in "${SHARED_FILES[@]}"; do
            mkdir -p "$(dirname "$PROXY_DIR/$rel")"
            cp "$C64ERMU_ROOT/$rel" "$PROXY_DIR/$rel"
            echo "SYNCED: $rel"
        done
        echo -e "${GREEN}OK: ${#SHARED_FILES[@]} shared core files synced from c64ermu.${NC}"
        return 0
    fi

    local drift=0
    local rel
    for rel in "${SHARED_FILES[@]}"; do
        if [ ! -f "$PROXY_DIR/$rel" ]; then
            echo -e "${RED}DRIFT (missing): $rel${NC}" >&2
            drift=1
            continue
        fi
        if ! cmp -s "$C64ERMU_ROOT/$rel" "$PROXY_DIR/$rel"; then
            echo -e "${RED}DRIFT (differs): $rel${NC}" >&2
            drift=1
        fi
    done

    if [ "$drift" -ne 0 ]; then
        echo -e "${RED}ERROR: Shared core files drifted from c64ermu! Run './build.sh sync'.${NC}" >&2
        return 1
    fi
    echo -e "${GREEN}OK: All ${#SHARED_FILES[@]} shared core files match c64ermu byte-for-byte.${NC}"
}

ensure_out_dir() {
    mkdir -p "$OUT_DIR"
    OUT_DIR="$(cd "$OUT_DIR" && pwd)"
}

write_bundle_readme() {
    local dest="$1"
    local bin_name="$2"
    cat > "$dest" <<EOF
Retro Net Proxy 1.0.0
=====================
Clean-room multi-protocol retro network proxy (HTTP/HTTPS, TCP, UDP BSRP1
auto-discovery, and C64 OS Commodore Network Protocol / CNP) — byte-for-byte
aligned with c64ermu (Apache 2.0 License).

Quick Start (Loopback Only — Default)
-------------------------------------
  ./${bin_name}

Quick Start (Home LAN for Real C64/C128, Ultimate 64, VICE & C64 OS)
--------------------------------------------------------------------
  ./${bin_name} \\
    --bind 192.168.1.50 --port 8080 \\
    --cnp-port 6400 \\
    --client-allow 192.168.1.0/24 \\
    --user-agent mobile \\
    --js-mode lite \\
    --image-mode petscii

Auto-Discovery
--------------
Responds to BSRP1 UDP probes on port 6408 by default (disable with --no-discover).
When bound to 127.0.0.1, discovery stays strictly local; on a LAN IP, probes
outside --client-allow are silently dropped.

Security Notes
--------------
- Always pass --client-allow <your-lan-cidr> when binding a non-loopback IP.
- Private LAN / loopback upstream destinations are blocked by default (SSRF guard).
- Run './${bin_name} --help' for all options.
EOF
}

package_tarball() {
    local target="$1"
    local bin_path="$2"
    ensure_out_dir
    local stage_dir="$OUT_DIR/.stage-${target}"
    local folder="retro-net-proxy-${target}"
    local archive="$OUT_DIR/${folder}.tar.gz"

    rm -rf "$stage_dir" "$archive"
    mkdir -p "$stage_dir/$folder"
    cp "$bin_path" "$stage_dir/$folder/retro-net-proxy"
    chmod +x "$stage_dir/$folder/retro-net-proxy"
    write_bundle_readme "$stage_dir/$folder/README.txt" "retro-net-proxy"
    [ -f "$LICENSE_FILE" ] && cp "$LICENSE_FILE" "$stage_dir/$folder/LICENSE"
    tar -czf "$archive" -C "$stage_dir" "$folder"
    rm -rf "$stage_dir"
    echo -e "${GREEN}[PACKAGED]${NC} $archive ($(wc -c < "$archive" | tr -d ' ') bytes)"
}

package_zip() {
    local target="$1"
    local bin_path="$2"
    ensure_out_dir
    local stage_dir="$OUT_DIR/.stage-${target}"
    local folder="retro-net-proxy-${target}"
    local archive="$OUT_DIR/${folder}.zip"

    rm -rf "$stage_dir" "$archive"
    mkdir -p "$stage_dir/$folder"
    cp "$bin_path" "$stage_dir/$folder/retro-net-proxy.exe"
    write_bundle_readme "$stage_dir/$folder/README.txt" "retro-net-proxy.exe"
    [ -f "$LICENSE_FILE" ] && cp "$LICENSE_FILE" "$stage_dir/$folder/LICENSE"
    (cd "$stage_dir" && zip -qr "$archive" "$folder")
    rm -rf "$stage_dir"
    echo -e "${GREEN}[PACKAGED]${NC} $archive ($(wc -c < "$archive" | tr -d ' ') bytes)"
}

build_local() {
    local run_ctest="${1:-false}"
    local bdir="$PROXY_DIR/build"
    if [ "$BUILD_TYPE" = "Debug" ]; then
        bdir="$PROXY_DIR/build-debug"
    fi
    if $DO_CLEAN; then
        rm -rf "$bdir"
    fi
    echo -e "${BLUE}=== Building Retro Net Proxy (${BUILD_TYPE}) ===${NC}"
    local gen_args=()
    while IFS= read -r line; do
        [ -n "$line" ] && gen_args+=("$line")
    done < <(cmake_generator_args)

    cmake -S "$PROXY_DIR" -B "$bdir" "${gen_args[@]+"${gen_args[@]}"}" \
        -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
        -DBUILD_TESTING=ON
    cmake --build "$bdir" --target retro-net-proxy test_retro_net_proxy test_proxy_engine test_retro_js_engine test_cnp_and_discovery --parallel
    ctest --test-dir "$bdir" --output-on-failure
}

NOTARY_ARGS=()
NOTARY_DESC=""
resolve_notary_auth() {
    if [ -n "$EXPLICIT_PROFILE" ]; then
        NOTARY_ARGS=(--keychain-profile "$EXPLICIT_PROFILE")
        NOTARY_DESC="keychain profile: $EXPLICIT_PROFILE"
        return 0
    fi
    local key_path="${APP_STORE_CONNECT_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_2VJR6B5NF6.p8}"
    local key_id="${APP_STORE_CONNECT_KEY_ID:-2VJR6B5NF6}"
    local issuer="${APP_STORE_CONNECT_ISSUER_ID:-cf8fbfb8-146c-4bb7-8f6e-b929278a2ca4}"
    if [ -r "$key_path" ] && [ -n "$key_id" ] && [ -n "$issuer" ]; then
        NOTARY_ARGS=(--key "$key_path" --key-id "$key_id" --issuer "$issuer")
        NOTARY_DESC="App Store Connect API key: $key_id"
        return 0
    fi
    NOTARY_ARGS=(--keychain-profile "c64ermu-notary")
    NOTARY_DESC="keychain profile: c64ermu-notary"
}

build_macos_universal_slices() {
    local b_arm="$PROXY_DIR/build-macos-arm64"
    local b_x64="$PROXY_DIR/build-macos-x86_64"
    if $DO_CLEAN; then
        rm -rf "$b_arm" "$b_x64"
    fi
    local gen_args=()
    while IFS= read -r line; do
        [ -n "$line" ] && gen_args+=("$line")
    done < <(cmake_generator_args)

    cmake -S "$PROXY_DIR" -B "$b_arm" "${gen_args[@]+"${gen_args[@]}"}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_OSX_ARCHITECTURES=arm64 \
        -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0 \
        -DBUILD_TESTING=ON
    cmake --build "$b_arm" --target retro-net-proxy test_retro_net_proxy test_proxy_engine test_retro_js_engine test_cnp_and_discovery --parallel
    if [ "$(uname -m)" = "arm64" ]; then
        ctest --test-dir "$b_arm" --output-on-failure
    fi

    cmake -S "$PROXY_DIR" -B "$b_x64" "${gen_args[@]+"${gen_args[@]}"}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_OSX_ARCHITECTURES=x86_64 \
        -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0 \
        -DBUILD_TESTING=ON
    cmake --build "$b_x64" --target retro-net-proxy test_retro_net_proxy test_proxy_engine test_retro_js_engine test_cnp_and_discovery --parallel
    if [ "$(uname -m)" = "x86_64" ]; then
        ctest --test-dir "$b_x64" --output-on-failure
    fi
}

build_macos_cli() {
    echo -e "${BLUE}=== Building macOS Universal2 CLI (arm64 + x86_64) ===${NC}"
    build_macos_universal_slices
    local b_arm="$PROXY_DIR/build-macos-arm64"
    local b_x64="$PROXY_DIR/build-macos-x86_64"
    local fat="$b_arm/retro-net-proxy-universal"

    lipo -create "$b_arm/retro-net-proxy" "$b_x64/retro-net-proxy" -output "$fat"
    strip -x "$fat"
    lipo -info "$fat"
    if otool -L "$fat" | grep -E '/opt/homebrew|/usr/local'; then
        echo -e "${RED}ERROR: non-system dylib detected in macOS universal CLI binary!${NC}" >&2
        exit 1
    fi
    package_tarball "macos-universal" "$fat"
}

build_macos_full() {
    echo -e "${BLUE}=== Building macOS Universal2 CLI + SwiftUI Menu Bar App ===${NC}"
    ensure_out_dir
    build_macos_universal_slices

    local b_arm="$PROXY_DIR/build-macos-arm64"
    local b_x64="$PROXY_DIR/build-macos-x86_64"
    local work_dir
    work_dir="$(mktemp -d /tmp/retro_net_proxy_macos_XXXXXX)"
    trap 'rm -rf "'"$work_dir"'"' RETURN

    local cli_bin="$work_dir/retro-net-proxy"
    lipo -create "$b_arm/retro-net-proxy" "$b_x64/retro-net-proxy" -output "$cli_bin"
    strip -x "$cli_bin"
    lipo -info "$cli_bin"
    if otool -L "$cli_bin" | grep -E '/opt/homebrew|/usr/local'; then
        echo -e "${RED}ERROR: non-system dylib detected in macOS CLI binary!${NC}" >&2
        exit 1
    fi

    echo "--> Compiling Universal2 SwiftUI Menu Bar App..."
    local sdk_path
    sdk_path="$(xcrun --show-sdk-path)"

    compile_swift_arch() {
        local arch="$1"
        local build_dir="$2"
        local out_bin="$3"
        local libs=(
            "$build_dir/libretro_net_proxy_lib.a"
            "$build_dir/_deps/miniz-build/libminiz.a"
            "$build_dir/_deps/libwebp-build/libwebpdecoder.a"
        )
        if [ -f "$build_dir/_deps/libwebp-build/libsharpyuv.a" ]; then
            libs+=("$build_dir/_deps/libwebp-build/libsharpyuv.a")
        fi
        swiftc \
            -parse-as-library \
            -O -whole-module-optimization \
            -target "${arch}-apple-macos13.0" \
            -sdk "$sdk_path" \
            -import-objc-header "$PROXY_DIR/include/standalone/c_api.h" \
            -I "$PROXY_DIR/include" \
            "$MACOS_APP_DIR/RetroNetProxyApp.swift" \
            "${libs[@]}" \
            -Xlinker -lcurl \
            -Xlinker -lc++ \
            -framework SwiftUI \
            -framework AppKit \
            -o "$out_bin"
    }

    compile_swift_arch arm64 "$b_arm" "$work_dir/gui-arm64"
    compile_swift_arch x86_64 "$b_x64" "$work_dir/gui-x86_64"

    local gui_bin="$work_dir/Retro Net Proxy"
    lipo -create "$work_dir/gui-arm64" "$work_dir/gui-x86_64" -output "$gui_bin"
    strip -x "$gui_bin"
    lipo -info "$gui_bin"
    if otool -L "$gui_bin" | grep -E '/opt/homebrew|/usr/local'; then
        echo -e "${RED}ERROR: non-system dylib detected in macOS GUI binary!${NC}" >&2
        exit 1
    fi

    local icon_icns="$work_dir/AppIcon.icns"
    python3 "$MACOS_APP_DIR/generate_icon.py" "$icon_icns"

    local dev_id_app=""
    local apple_dist=""
    local mas_installer=""
    if $DO_SIGN || $DO_NOTARIZE || $DO_APP_STORE; then
        dev_id_app="$(security find-identity -v -p codesigning 2>/dev/null | grep 'Developer ID Application' | head -1 | awk '{print $2}' || true)"
        apple_dist="$(security find-identity -v -p codesigning 2>/dev/null | grep 'Apple Distribution' | head -1 | awk '{print $2}' || true)"
        mas_installer="$(security find-identity -v -p basic 2>/dev/null | grep '3rd Party Mac Developer Installer' | head -1 | awk '{print $2}' || true)"
    fi
    if ($DO_SIGN || $DO_NOTARIZE) && [ -z "$dev_id_app" ]; then
        echo -e "${RED}ERROR: No 'Developer ID Application' certificate found in Keychain.${NC}" >&2
        exit 1
    fi
    if $DO_NOTARIZE; then
        resolve_notary_auth
        echo "Developer ID cert: $dev_id_app"
        echo "Notary auth:       $NOTARY_DESC"
    fi

    # 1. CLI packages (.tar.gz + .zip + .dmg)
    if $DO_SIGN; then
        codesign --force --timestamp --options runtime \
            --entitlements "$MACOS_APP_DIR/RetroNetProxy-DeveloperID.entitlements" \
            --sign "$dev_id_app" \
            "$cli_bin"
        codesign --verify --strict --verbose=1 "$cli_bin"
    fi

    local cli_stage="$work_dir/cli_stage/retro-net-proxy-macos-universal"
    mkdir -p "$cli_stage"
    cp "$cli_bin" "$cli_stage/retro-net-proxy"
    chmod +x "$cli_stage/retro-net-proxy"
    write_bundle_readme "$cli_stage/README.txt" "retro-net-proxy"
    [ -f "$LICENSE_FILE" ] && cp "$LICENSE_FILE" "$cli_stage/LICENSE"

    local cli_zip="$OUT_DIR/retro-net-proxy-macos-universal.zip"
    local cli_tar="$OUT_DIR/retro-net-proxy-macos-universal.tar.gz"
    rm -f "$cli_zip" "$cli_tar"
    ditto -c -k --keepParent "$cli_stage" "$cli_zip"
    tar -czf "$cli_tar" -C "$work_dir/cli_stage" "retro-net-proxy-macos-universal"
    echo -e "${GREEN}[PACKAGED]${NC} $cli_tar ($(wc -c < "$cli_tar" | tr -d ' ') bytes)"
    echo -e "${GREEN}[PACKAGED]${NC} $cli_zip ($(wc -c < "$cli_zip" | tr -d ' ') bytes)"

    if $DO_NOTARIZE; then
        echo "--> Submitting CLI zip to Apple Notary Service..."
        xcrun notarytool submit "$cli_zip" "${NOTARY_ARGS[@]}" --wait
    fi

    local cli_dmg="$OUT_DIR/Retro-Net-Proxy-CLI-macos-universal.dmg"
    rm -f "$cli_dmg"
    diskutil image create from \
        --volumeName "Retro Net Proxy CLI" \
        --format UDZO \
        "$cli_stage" "$cli_dmg"
    if $DO_SIGN; then
        codesign --force --timestamp --sign "$dev_id_app" "$cli_dmg"
    fi
    if $DO_NOTARIZE; then
        echo "--> Submitting CLI DMG to Apple Notary Service..."
        xcrun notarytool submit "$cli_dmg" "${NOTARY_ARGS[@]}" --wait
        xcrun stapler staple "$cli_dmg"
        xcrun stapler validate "$cli_dmg"
    fi
    echo -e "${GREEN}[PACKAGED]${NC} $cli_dmg ($(wc -c < "$cli_dmg" | tr -d ' ') bytes)"

    # 2. Direct-download SwiftUI Menu Bar App (.app + .dmg)
    local app_name="Retro Net Proxy.app"
    local dev_app="$work_dir/dev_app/$app_name"
    mkdir -p "$dev_app/Contents/MacOS" "$dev_app/Contents/Resources"
    cp "$gui_bin" "$dev_app/Contents/MacOS/Retro Net Proxy"
    cp "$cli_bin" "$dev_app/Contents/MacOS/retro-net-proxy"
    chmod +x "$dev_app/Contents/MacOS/Retro Net Proxy" "$dev_app/Contents/MacOS/retro-net-proxy"
    cp "$MACOS_APP_DIR/Info.plist" "$dev_app/Contents/Info.plist"
    cp "$icon_icns" "$dev_app/Contents/Resources/AppIcon.icns"
    [ -f "$LICENSE_FILE" ] && cp "$LICENSE_FILE" "$dev_app/Contents/Resources/LICENSE"
    xattr -cr "$dev_app" 2>/dev/null || true

    if $DO_SIGN; then
        codesign --force --timestamp --options runtime \
            --entitlements "$MACOS_APP_DIR/RetroNetProxy-DeveloperID.entitlements" \
            --sign "$dev_id_app" \
            "$dev_app/Contents/MacOS/retro-net-proxy"
        codesign --force --timestamp --options runtime \
            --entitlements "$MACOS_APP_DIR/RetroNetProxy-DeveloperID.entitlements" \
            --sign "$dev_id_app" \
            "$dev_app"
        codesign --verify --deep --strict --verbose=1 "$dev_app"
    else
        codesign --force --deep --sign - "$dev_app" 2>/dev/null || true
    fi

    if $DO_NOTARIZE; then
        local app_notary_zip="$work_dir/app_notary.zip"
        ditto -c -k --keepParent "$dev_app" "$app_notary_zip"
        echo "--> Submitting Retro Net Proxy.app to Apple Notary Service..."
        xcrun notarytool submit "$app_notary_zip" "${NOTARY_ARGS[@]}" --wait
        xcrun stapler staple "$dev_app"
        xcrun stapler validate "$dev_app"
        spctl --assess --type execute --verbose=4 "$dev_app" || true
    fi

    local dmg_stage="$work_dir/dmg_stage"
    mkdir -p "$dmg_stage"
    ditto "$dev_app" "$dmg_stage/$app_name"
    ln -s /Applications "$dmg_stage/Applications"
    write_bundle_readme "$dmg_stage/CLI-README.txt" "retro-net-proxy"

    local app_dmg="$OUT_DIR/Retro-Net-Proxy-macos-universal.dmg"
    rm -f "$app_dmg"
    diskutil image create from \
        --volumeName "Retro Net Proxy" \
        --format UDZO \
        "$dmg_stage" "$app_dmg"
    if $DO_SIGN; then
        codesign --force --timestamp --sign "$dev_id_app" "$app_dmg"
    fi
    if $DO_NOTARIZE; then
        echo "--> Submitting Retro-Net-Proxy-macos-universal.dmg to Apple Notary Service..."
        xcrun notarytool submit "$app_dmg" "${NOTARY_ARGS[@]}" --wait
        xcrun stapler staple "$app_dmg"
        xcrun stapler validate "$app_dmg"
    fi
    echo -e "${GREEN}[PACKAGED]${NC} $app_dmg ($(wc -c < "$app_dmg" | tr -d ' ') bytes)"

    # 3. Optional Sandboxed Mac App Store .pkg
    if $DO_APP_STORE; then
        if [ -z "$apple_dist" ] || [ -z "$mas_installer" ]; then
            echo -e "${RED}ERROR: --app-store requires 'Apple Distribution' and '3rd Party Mac Developer Installer' certificates.${NC}" >&2
            exit 1
        fi
        local mas_app="$work_dir/mas_app/$app_name"
        mkdir -p "$mas_app/Contents/MacOS" "$mas_app/Contents/Resources"
        cp "$gui_bin" "$mas_app/Contents/MacOS/Retro Net Proxy"
        chmod +x "$mas_app/Contents/MacOS/Retro Net Proxy"
        cp "$MACOS_APP_DIR/Info.plist" "$mas_app/Contents/Info.plist"
        cp "$icon_icns" "$mas_app/Contents/Resources/AppIcon.icns"
        [ -f "$LICENSE_FILE" ] && cp "$LICENSE_FILE" "$mas_app/Contents/Resources/LICENSE"
        xattr -cr "$mas_app" 2>/dev/null || true

        codesign --force --timestamp --options runtime \
            --entitlements "$MACOS_APP_DIR/RetroNetProxy-AppStore.entitlements" \
            --sign "$apple_dist" \
            "$mas_app"
        codesign --verify --deep --strict --verbose=1 "$mas_app"

        local mas_pkg="$OUT_DIR/Retro-Net-Proxy-AppStore.pkg"
        rm -f "$mas_pkg"
        productbuild \
            --component "$mas_app" /Applications \
            --sign "$mas_installer" \
            "$mas_pkg"
        pkgutil --check-signature "$mas_pkg"
        echo -e "${GREEN}[PACKAGED MAS]${NC} $mas_pkg ($(wc -c < "$mas_pkg" | tr -d ' ') bytes)"
    fi
}

build_windows_x86_64() {
    echo -e "${BLUE}=== Building Windows x86_64 (MinGW-w64 + static Schannel libcurl) ===${NC}"
    if [ ! -f "$MINGW_TOOLCHAIN" ]; then
        echo -e "${RED}ERROR: MinGW-w64 toolchain file not found at $MINGW_TOOLCHAIN${NC}" >&2
        exit 1
    fi
    local b_win="$PROXY_DIR/build-windows-x86_64"
    if $DO_CLEAN; then
        rm -rf "$b_win"
    fi
    local gen_args=()
    while IFS= read -r line; do
        [ -n "$line" ] && gen_args+=("$line")
    done < <(cmake_generator_args)

    cmake -S "$PROXY_DIR" -B "$b_win" "${gen_args[@]+"${gen_args[@]}"}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_TOOLCHAIN_FILE="$MINGW_TOOLCHAIN" \
        -DRETRO_PROXY_VENDOR_CURL=ON \
        -DBUILD_TESTING=ON
    cmake --build "$b_win" --target retro-net-proxy test_retro_net_proxy --parallel
    x86_64-w64-mingw32-strip "$b_win/retro-net-proxy.exe"
    file "$b_win/retro-net-proxy.exe"
    if x86_64-w64-mingw32-objdump -p "$b_win/retro-net-proxy.exe" | grep -iE 'libgcc|libstdc\+\+|libwinpthread|libcurl|libssl'; then
        echo -e "${RED}ERROR: non-system DLL dependency detected in Windows binary!${NC}" >&2
        exit 1
    fi
    package_zip "windows-x86_64" "$b_win/retro-net-proxy.exe"
}

build_linux_docker() {
    local target="$1"
    local docker_platform="$2"
    local image="retro-net-proxy-builder-${target}:ubuntu2204"
    echo -e "${BLUE}=== Building ${target} (${docker_platform}, Ubuntu 22.04 glibc 2.35, static curl+mbedTLS) ===${NC}"

    if $DO_CLEAN; then
        rm -rf "$PROXY_DIR/build-${target}"
    fi

    if ! docker info >/dev/null 2>&1; then
        if command -v orb >/dev/null 2>&1; then
            orb start
        else
            echo -e "${RED}ERROR: Docker daemon is not running for ${target}${NC}" >&2
            exit 1
        fi
    fi

    if ! docker image inspect "$image" >/dev/null 2>&1; then
        echo "--> Caching reusable Linux builder image ${image} (${docker_platform})..."
        docker build --platform "$docker_platform" -t "$image" - <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::ForceIPv4=true update && \
    apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
      build-essential cmake ninja-build python3 ca-certificates file && \
    rm -rf /var/lib/apt/lists/*
DOCKERFILE
    fi

    # Mount parent directory if inside a c64ermu checkout (reuses local _deps cache offline),
    # otherwise mount PROXY_DIR directly for 100% standalone operation.
    local mount_root="$PROXY_DIR"
    local src_in_container="/workspace"
    local b_in_container="/workspace/build-${target}"
    if [ -n "$C64ERMU_ROOT" ] && [ -d "$C64ERMU_ROOT/builds" ] && [ "$PARENT_DIR" = "$C64ERMU_ROOT" ]; then
        mount_root="$C64ERMU_ROOT"
        src_in_container="/workspace/$(basename "$PROXY_DIR")"
        b_in_container="${src_in_container}/build-${target}"
    fi

    docker run --rm --platform "$docker_platform" \
        -v "$mount_root:/workspace" \
        -w /workspace \
        "$image" bash -euo pipefail -c "
            cmake -S '${src_in_container}' -B '${b_in_container}' -G Ninja \
                -DCMAKE_BUILD_TYPE=Release \
                -DRETRO_PROXY_VENDOR_CURL=ON \
                -DRETRO_PROXY_STATIC_RUNTIME=ON \
                -DBUILD_TESTING=ON
            cmake --build '${b_in_container}' --target retro-net-proxy test_retro_net_proxy test_proxy_engine test_retro_js_engine test_cnp_and_discovery --parallel
            ctest --test-dir '${b_in_container}' --output-on-failure
            strip '${b_in_container}/retro-net-proxy'
            file '${b_in_container}/retro-net-proxy'
            ldd '${b_in_container}/retro-net-proxy'
        "
    package_tarball "$target" "$PROXY_DIR/build-${target}/retro-net-proxy"
}

DID_RELEASE=false
NEED_PARITY_CHECK=false
for t in "${TARGETS[@]}"; do
    case "$t" in
        local|test|tests|macos|macos-cli|windows-x86_64|linux-x86_64|linux-arm64|linux-armv7)
            NEED_PARITY_CHECK=true
            ;;
    esac
done

# Run sync first if explicitly requested alongside build targets
for t in "${TARGETS[@]}"; do
    if [ "$t" = "sync" ]; then
        run_sync sync
    fi
done

if $NEED_PARITY_CHECK; then
    run_sync check
fi

for t in "${TARGETS[@]}"; do
    case "$t" in
        sync) ;;
        sync-check) run_sync check ;;
        local) build_local false ;;
        test|tests) build_local true ;;
        macos) build_macos_full; DID_RELEASE=true ;;
        macos-cli) build_macos_cli; DID_RELEASE=true ;;
        windows-x86_64) build_windows_x86_64; DID_RELEASE=true ;;
        linux-x86_64) build_linux_docker "linux-x86_64" "linux/amd64"; DID_RELEASE=true ;;
        linux-arm64) build_linux_docker "linux-arm64" "linux/arm64"; DID_RELEASE=true ;;
        linux-armv7) build_linux_docker "linux-armv7" "linux/arm/v7"; DID_RELEASE=true ;;
    esac
done

if $DID_RELEASE; then
    ensure_out_dir
    (
        cd "$OUT_DIR"
        rm -f SHA256SUMS.txt
        if command -v shasum >/dev/null 2>&1; then
            shasum -a 256 *.tar.gz *.zip *.dmg *.pkg 2>/dev/null | sort -k2 > SHA256SUMS.txt || true
        elif command -v sha256sum >/dev/null 2>&1; then
            sha256sum *.tar.gz *.zip *.dmg *.pkg 2>/dev/null | sort -k2 > SHA256SUMS.txt || true
        fi
    )
    echo -e "${BLUE}=== Release Manifest ($OUT_DIR/SHA256SUMS.txt) ===${NC}"
    cat "$OUT_DIR/SHA256SUMS.txt"

    if $STAGE_WEB && [ -n "$C64ERMU_ROOT" ] && [ -d "$C64ERMU_ROOT/web/site/breadsurf" ]; then
        WEB_PROXY_DIR="$C64ERMU_ROOT/web/site/breadsurf/proxy"
        mkdir -p "$WEB_PROXY_DIR"
        cp -f "$OUT_DIR"/*.tar.gz "$OUT_DIR"/*.zip "$OUT_DIR"/*.dmg "$OUT_DIR"/SHA256SUMS.txt "$WEB_PROXY_DIR/" 2>/dev/null || true
        echo -e "${GREEN}[STAGED]${NC} Published standalone proxy releases to $WEB_PROXY_DIR"
    fi
fi
