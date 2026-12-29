/*
 * c64ermu, a Commodore 64™ emulator
 *
 * Copyright (c) 2026, Marco Ermini <marco.ermini.dr@ieee.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * @file retro_net_proxy.hpp
 * @brief Host-side HTTP-to-HTTPS and retro-HTML simplification proxy with
 *        clean-room PNG/BMP/GIF/JPEG/SVG decoding to ASCII / PETSCII art
 *        for unmodified C64 browsers (Contiki WEBBROWSER).
 *
 * Security invariants (docs/skills/THREAT_SECURITY_MODEL.md &
 * docs/skills/NETWORK-SECURITY-PROGRAMMING.md):
 * - Pure data only: NEVER synthesizes executable .prg binaries or script payloads.
 * - Every initial host, same-origin tty alternate, image URL, and HTTP 3xx
 *   redirect hop is validated against umnet::DestinationPolicy (plus DNS
 *   resolution IP pinning via CURLOPT_RESOLVE to block DNS rebinding TOCTOU).
 * - Under APPLE_APP_STORE / EU_APP_STORE (C64ERMU_APPLE_STORE_RESTRICTED_WEB),
 *   all proxied and raw web browsing is compile-time locked to exact
 *   c64ermu.com / www.c64ermu.com / c64ermu.online hosts to preserve the 4+
 *   App Store Age Rating.
 * - Under g_offline == true, every request fails closed (503) with zero host
 *   sockets opened.
 * - Image rendering uses an opaque bounded session token table
 *   (/__c64img/<16-hex>) so guests cannot forge open-proxy image fetches.
 */

#ifndef C64ERMU_UMNET_RETRO_NET_PROXY_HPP
#define C64ERMU_UMNET_RETRO_NET_PROXY_HPP

#include "umnet/destination_policy.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#if defined(APPLE_APP_STORE) || defined(EU_APP_STORE)
#define C64ERMU_APPLE_STORE_RESTRICTED_WEB 1
#else
#define C64ERMU_APPLE_STORE_RESTRICTED_WEB 0
#endif

namespace umnet {

/** @brief Retro image rendering mode for Contiki HTML output. */
enum class RetroImageMode : int {
  kOff = 0,     ///< Alt-text only (no image fetch or pixel art link).
  kAscii = 1,   ///< Dense non-space ASCII luminance art (Contiki-safe).
  kPetscii = 2, ///< Contiki-safe PETSCII block/dither glyph art.
};

/** @brief Upstream User-Agent profile advertised by RetroNetProxy. */
enum class RetroUserAgentMode : int {
  kBreadSurf = 0, ///< Forward guest User-Agent (e.g. BreadSurf/1.0 (C64)).
  kMobile = 1,    ///< Modern mobile phone browser UA + mobile client hints.
  kDesktop = 2,   ///< Modern desktop browser UA.
};

/** @brief JavaScript execution mode for RetroNetProxy / BreadSurf. */
enum class RetroJsMode : int {
  kOff = 0,      ///< Tier 1 zero-JS hydration & <noscript> only.
  kLite = 1,     ///< Tier 2 clean-room sandboxed JS + DOM-Lite in proxy.
  kHardware = 2, ///< Prefer real-hardware C64/65816 JS.OVL/CSS.OVL when advertised.
};

/** @brief Parse a CLI/CFG/UI token into RetroImageMode ("off"/"ascii"/"petscii"). */
RetroImageMode parse_retro_image_mode(std::string_view token,
                                      bool *valid = nullptr);

/** @brief Return the canonical UI label ("Off", "ASCII", "PETSCII"). */
const char *retro_image_mode_label(RetroImageMode mode);

/** @brief Return the canonical CFG/CLI token ("off", "ascii", "petscii"). */
const char *retro_image_mode_cfg_value(RetroImageMode mode);

/** @brief Parse UA token ("breadsurf"/"mobile"/"desktop"). */
RetroUserAgentMode parse_retro_user_agent_mode(std::string_view token,
                                               bool *valid = nullptr);

/** @brief Return canonical UI label ("BreadSurf", "Mobile", "Desktop"). */
const char *retro_user_agent_mode_label(RetroUserAgentMode mode);

/** @brief Return canonical CFG/CLI token ("breadsurf", "mobile", "desktop"). */
const char *retro_user_agent_mode_cfg_value(RetroUserAgentMode mode);

/** @brief Parse JS mode token ("off"/"lite"/"hardware"). */
RetroJsMode parse_retro_js_mode(std::string_view token,
                                bool *valid = nullptr);

/** @brief Return canonical UI label ("Off", "Lite", "Hardware"). */
const char *retro_js_mode_label(RetroJsMode mode);

/** @brief Return canonical CFG/CLI token ("off", "lite", "hardware"). */
const char *retro_js_mode_cfg_value(RetroJsMode mode);

/** @brief Parse image width token ("auto", "20", "32", "38", "76") -> 0 for Auto. */
int parse_retro_image_width(std::string_view token, bool *valid = nullptr);

/** @brief Format image width (0 -> "Auto", else decimal string). */
std::string retro_image_width_label(int width_cols);

/**
 * @brief Normalize and validate an initial Contiki browser home URL.
 *
 * Accepts `"none"` / `"off"` / `""` (returns empty string = disabled), or an
 * `http://` / `https://` / bare hostname URL (normalized to `http://.../` for
 * Contiki's port-80 browser, which RetroNetProxy upgrades to verified HTTPS).
 * Rejects control characters, forbidden schemes, and URLs exceeding Contiki's
 * 78-character URL bar. Under Apple App Store lock (`restrict_to_c64ermu_only`),
 * non-`c64ermu.com` hosts clamp to `"http://c64ermu.com/"`.
 *
 * @param raw User-supplied URL token.
 * @param restrict_to_c64ermu_only True when Apple App Store 4+ lock is active.
 * @param valid Optional output set to false on invalid syntax/scheme.
 * @return Normalized URL (or empty when disabled/invalid).
 */
std::string normalize_retro_home_url(std::string_view raw,
                                     bool restrict_to_c64ermu_only = false,
                                     bool *valid = nullptr);

/** @brief Runtime configuration for RetroNetProxy. */
struct RetroProxyConfig {
  bool enabled = false;
  bool images_enabled = true;
  RetroImageMode image_mode = RetroImageMode::kAscii;
  bool https_upgrade = true;
  bool emulate_unsupported_tags = true;
  /** Upstream User-Agent profile ("breadsurf", "mobile", "desktop"). */
  RetroUserAgentMode user_agent_mode = RetroUserAgentMode::kBreadSurf;
  /** Tier-2 JavaScript execution mode ("off", "lite", "hardware"). */
  RetroJsMode js_mode = RetroJsMode::kLite;
  /** Fetch up to kMaxExternalStylesheets bounded same-policy CSS sheets. */
  bool fetch_external_css = true;
  /** Virtual viewport width (px) used when evaluating @media rules. */
  int mobile_viewport_px = 390;
  /** Target columns: 0 = Auto (38 on 40-col C64, 76 on 80-col C128 VDC). */
  int image_width_cols = 0;
  /** True when the active emulated machine displays an 80-column screen. */
  bool machine_80_col = false;
  /**
   * When true, strictly restricts all proxied requests, redirects, and image
   * fetches to c64ermu.com / www.c64ermu.com / c64ermu.online.
   * Compile-time forced to true when C64ERMU_APPLE_STORE_RESTRICTED_WEB == 1.
   */
  bool restrict_to_c64ermu_only = (C64ERMU_APPLE_STORE_RESTRICTED_WEB != 0);
  /** Initial URL auto-navigated by Contiki WEBBROWSER/WEBBROWSER80 (empty = disabled). */
  std::string home_url = "http://c64ermu.com/";
};

/** @brief Parsed HTTP/HTTPS URL validated for proxy fetch. */
struct ParsedProxyUrl {
  std::string scheme; ///< "http" or "https"
  std::string host;   ///< Lowercase host without brackets or port
  uint16_t port = 80;
  std::string path;   ///< Always starts with '/'
};

/** @brief Parsed guest HTTP/1.x request received over SLIRP port 80. */
struct GuestHttpRequest {
  std::string method;     ///< "GET" or "HEAD"
  std::string target;     ///< Raw request target (normalized to start with '/')
  std::string host;       ///< Host header value (lowercased, port stripped)
  uint16_t host_port = 80;
  std::string user_agent; ///< Sanitized single-line User-Agent
  std::string accept;     ///< Sanitized single-line Accept header (optional)
  std::string cookie;     ///< Sanitized single-line Cookie header (optional)
  std::string x_bs_ua;    ///< Optional guest UA profile override ("breadsurf"/"mobile"/"desktop")
  std::string x_bs_hw;    ///< Optional guest hardware capabilities (e.g. "T3,64M,64MHZ,CSS,JS")
};

/** @brief Upstream HTTP/HTTPS request passed to the fetcher seam. */
struct RetroFetchRequest {
  std::string url;
  std::string host;
  uint16_t port = 80;
  std::string pinned_ip; ///< Resolved IP validated against DestinationPolicy
  std::string user_agent;
  std::string cookie;    ///< Sanitized Cookie header (same-origin hop only)
  bool mobile_headers = false; ///< True when advertising mobile client hints & Accept
  bool head_only = false;
  std::size_t max_bytes = 512 * 1024;
  int connect_timeout_sec = 5;
  int total_timeout_sec = 12;
};

/** @brief Upstream HTTP/HTTPS response returned by the fetcher seam. */
struct RetroFetchResponse {
  bool ok = false;
  long status_code = 0;
  std::string content_type;
  std::string location; ///< Raw HTTP Location header for manual 3xx handling
  std::vector<std::string> set_cookies; ///< Sanitized Set-Cookie headers (capped)
  std::string body;
  std::string error;
};

/** @brief Decoded RGBA raster image (width x height x 4 bytes). */
struct DecodedRetroImage {
  int width = 0;
  int height = 0;
  std::vector<uint8_t> rgba;
};

/**
 * @brief Host-side HTTP-to-HTTPS & retro-HTML simplification proxy with
 *        clean-room image decoders and bounded async job execution.
 */
class RetroNetProxy {
 public:
  /** Compile-time flag: true on Worldwide & EU Apple App Store builds. */
  static constexpr bool kAppleStoreRestrictedWeb =
      (C64ERMU_APPLE_STORE_RESTRICTED_WEB != 0);

  /** Maximum guest HTTP request bytes buffered before abort. */
  static constexpr std::size_t kMaxRequestBytes = 8192;
  /** Maximum upstream HTML response bytes fetched (512 KiB). */
  static constexpr std::size_t kMaxHtmlFetchBytes = 512 * 1024;
  /** Maximum upstream image response bytes fetched (2 MiB). */
  static constexpr std::size_t kMaxImageFetchBytes = 2 * 1024 * 1024;
  /** Maximum simplified HTML output sent back to C64 Contiki (12 KiB). */
  static constexpr std::size_t kMaxOutputHtmlBytes = 12288;
  /** Maximum HTTP 3xx redirect hops followed (every hop policy-checked). */
  static constexpr std::size_t kMaxRedirects = 5;
  /** Maximum opaque /__c64img/<token> entries retained in memory. */
  static constexpr std::size_t kMaxImageTokens = 128;
  /** Maximum opaque /__c64js/<token> interactive event entries retained in memory. */
  static constexpr std::size_t kMaxJsTokens = 64;
  /** Maximum concurrent async background fetch threads. */
  static constexpr std::size_t kMaxConcurrentFetches = 4;
  /** Maximum decoded image width or height (anti-bomb guard). */
  static constexpr uint32_t kMaxImageDimension = 4096;
  /** Maximum decoded image total pixel count (16 megapixels). */
  static constexpr uint64_t kMaxImagePixels = 16777216ull;
  /** Maximum SVG input bytes (256 KiB). */
  static constexpr std::size_t kMaxSvgBytes = 256 * 1024;
  /** Maximum SVG shape elements processed. */
  static constexpr std::size_t kMaxSvgElements = 2048;
  /** Maximum <style> + external CSS bytes parsed per page (64 KiB). */
  static constexpr std::size_t kMaxCssBytes = 65536;
  /** Maximum external <link rel="stylesheet"> files fetched per page. */
  static constexpr std::size_t kMaxExternalStylesheets = 3;
  /** Maximum bytes fetched per external stylesheet (32 KiB). */
  static constexpr std::size_t kMaxExternalCssFetchBytes = 32768;
  /** Maximum CSS selector rules stored per page. */
  static constexpr std::size_t kMaxCssRules = 256;
  /** Maximum tracked DOM style-stack nesting depth. */
  static constexpr std::size_t kMaxCssDomDepth = 64;
  /** Exact binary byte size of a Koala Painter multicolor image ($6000 load addr + 10001 B). */
  static constexpr std::size_t kKoalaBytes = 10003;
  /** Exact binary byte size of a C64 Hi-Res bitmap (8000 B bitmap + 1000 B screen RAM). */
  static constexpr std::size_t kHiResBytes = 9000;
  /** Exact binary byte size of a C64 hardware sprite (63 B data + 1 B pad). */
  static constexpr std::size_t kSpriteBytes = 64;
  /** Exact binary byte size of a C128 VDC 640x200 16-color RGBI image ("VDC1" 6 B + 16000 B bmp + 2000 B attr). */
  static constexpr std::size_t kVdc640x200Bytes = 18006;
  /** Exact binary byte size of a C128 VDC 640x400i interlaced 16-color RGBI image ("VDC1" 6 B + 32000 B bmp + 4000 B attr). */
  static constexpr std::size_t kVdc640x400iBytes = 36006;
  /** Maximum RSS/Atom/social feed items emitted per simplified feed page. */
  static constexpr std::size_t kMaxFeedItems = 16;
  /** Maximum Set-Cookie headers forwarded per upstream response. */
  static constexpr std::size_t kMaxSetCookies = 4;
  /** Maximum sanitized guest Cookie header byte length. */
  static constexpr std::size_t kMaxCookieHeaderBytes = 512;

  /** Injectable upstream fetcher callback (production uses libcurl + Mbed TLS). */
  using FetchFn = std::function<RetroFetchResponse(const RetroFetchRequest &)>;

  RetroNetProxy();
  ~RetroNetProxy();

  RetroNetProxy(const RetroNetProxy &) = delete;
  RetroNetProxy &operator=(const RetroNetProxy &) = delete;

  /** @brief Update runtime proxy configuration (enforces compile-time App Store lock). */
  void set_config(const RetroProxyConfig &config);

  /** @brief Return effective runtime configuration. */
  RetroProxyConfig config() const;

  /** @brief Return resolved image column width (Auto -> 76 on 80-col, 38 on 40-col). */
  int effective_image_width_cols() const;

  /** @brief Inject a custom upstream fetcher (used in hermetic tests). */
  void set_fetcher(FetchFn fn);

  /** @brief Reset fetcher back to the production libcurl implementation. */
  void reset_fetcher();

  /** @brief Cancel/abandon pending async responses and clear image token cache. */
  void clear_sessions();

  /**
   * @brief Check whether @p host is in the exact compile-time Apple App Store
   *        allowlist (`c64ermu.com`, `www.c64ermu.com`, `c64ermu.online`).
   */
  static bool is_c64ermu_allowed_host(std::string_view host);

  /**
   * @brief Parse and sanitize a raw guest HTTP/1.x request.
   *
   * Rejects non-GET/HEAD methods (including CONNECT), CRLF header injection,
   * missing Host, and requests exceeding kMaxRequestBytes.
   */
  static bool parse_guest_http_request(std::string_view raw,
                                       GuestHttpRequest *out,
                                       std::string *error = nullptr);

  /**
   * @brief Validate a candidate URL against scheme, userinfo, port, Apple
   *        App Store c64ermu.com-only allowlist, and DestinationPolicy IP rules.
   */
  static bool validate_target_url(std::string_view url,
                                  const DestinationPolicy &policy,
                                  bool restrict_c64ermu_only,
                                  ParsedProxyUrl *out,
                                  std::string *reason = nullptr);

  /**
   * @brief Resolve a potentially relative link against @p base_url.
   */
  static std::string resolve_relative_url(const ParsedProxyUrl &base_url,
                                          std::string_view href);

  /**
   * @brief Detect a standard same-origin `<link rel="alternate" media="tty" href="...">`.
   */
  static std::optional<std::string> detect_tty_alternate_url(
      std::string_view html, const ParsedProxyUrl &base_url);

  /**
   * @brief Decode PNG, BMP, GIF, baseline JPEG, or safe SVG bytes into RGBA.
   *
   * Enforces strict dimension, pixel, and XXE/DOCTYPE guards.
   */
  static bool decode_image_to_rgba(const uint8_t *data, std::size_t size,
                                   std::string_view content_type,
                                   DecodedRetroImage *out,
                                   std::string *error = nullptr);

  /**
   * @brief Downscale and render @p image as Contiki-safe ASCII or PETSCII HTML.
   */
  static std::string render_image_to_retro_html(
      const DecodedRetroImage &image, RetroImageMode mode, int width_cols,
      const std::string &alt_text, const std::string &back_url);

  /**
   * @brief Map an sRGB pixel to the nearest VIC-II 16-color index in CIE L*a*b*.
   */
  static uint8_t map_rgb_to_c64_color(uint8_t r, uint8_t g, uint8_t b);

  /**
   * @brief Ensure readable foreground/background contrast (Delta-E76 >= 35).
   *
   * Returns @p fg unchanged when contrast is already sufficient; otherwise
   * picks the VIC-II palette color with maximum perceptual distance from @p bg.
   */
  static uint8_t ensure_c64_contrast(uint8_t fg, uint8_t bg);

  /** @brief Encode decoded RGBA image into exact 10,003-byte Koala Painter format. */
  static bool encode_image_to_koala(const DecodedRetroImage &image,
                                    std::vector<uint8_t> *out);

  /** @brief Encode decoded RGBA image into exact 9,000-byte C64 Hi-Res bitmap format. */
  static bool encode_image_to_hires(const DecodedRetroImage &image,
                                    std::vector<uint8_t> *out);

  /** @brief Encode decoded RGBA image into exact 64-byte C64 sprite (24x21) format. */
  static bool encode_image_to_sprite(const DecodedRetroImage &image,
                                     std::vector<uint8_t> *out,
                                     uint8_t *out_color = nullptr);

  /**
   * @brief Encode decoded RGBA image into C128 MOS 8563 VDC "VDC1" bitmap + RGBI
   *        attribute format (18,006 B for 640x200 or 36,006 B for 640x400i).
   */
  static bool encode_image_to_vdc(const DecodedRetroImage &image,
                                  bool interlaced,
                                  std::vector<uint8_t> *out);

  /**
   * @brief Simplify an RSS 2.0 / Atom XML or Mastodon/Bluesky JSON feed into
   *        clean, link-sanitized retro HTML (only http/https links preserved).
   */
  static std::string simplify_feed_to_retro_html(
      std::string_view payload, std::string_view content_type,
      const ParsedProxyUrl &base_url);

  /**
   * @brief Simplify modern HTML into Contiki/BreadSurf-compatible HTML,
   *        registering opaque /__c64img/<token> links when image rendering is active.
   *
   * @param preserve_rich_inline When true (BreadSurf User-Agent), preserves
   *        safe inline styling tags (`<b>`, `<i>`, `<u>`, `<s>`, `<code>`,
   *        `<mark>`) and sanitized `<body bgcolor>` instead of ASCII markers.
   * @param extra_css Optional pre-fetched external stylesheet CSS rules.
   * @param viewport_width_px Virtual viewport width (px) for @media rules.
   * @param js_executed True when scripts already executed (keeps <noscript> hidden).
   * @param preserve_hw_assets True when guest hardware (CSS.OVL/JS.OVL) requested
   *        compact raw style/script pass-through.
   */
  std::string simplify_html(
      std::string_view html,
      const ParsedProxyUrl &base_url,
      const std::string &guest_host,
      bool preserve_rich_inline = false,
      std::string_view extra_css = {},
      int viewport_width_px = 390,
      bool js_executed = false,
      bool preserve_hw_assets = false,
      const std::unordered_map<int, std::string> *js_handler_links = nullptr);

  /**
   * @brief Process a complete guest HTTP request synchronously and return a
   *        complete HTTP/1.0 response (headers + body).
   */
  std::string handle_http_request_sync(std::string_view raw_request,
                                       uint32_t dst_ip,
                                       const DestinationPolicy &policy);

  /**
   * @brief Asynchronous job handle used by HostNetRelay::poll() so network
   *        fetches never block the emulator frame loop.
   */
  struct AsyncJob {
    std::atomic<bool> done{false};
    std::string response;
  };

  /**
   * @brief Start an asynchronous proxy fetch on a bounded background thread.
   *
   * Returns a completed 503 response handle immediately if kMaxConcurrentFetches
   * is reached or if g_offline is true.
   */
  std::shared_ptr<AsyncJob> start_async_request(
      std::string raw_request, uint32_t dst_ip,
      const DestinationPolicy &policy);

  /** @brief Number of background proxy fetches currently active. */
  std::size_t active_fetch_count() const;

 private:
  struct ImageTokenEntry {
    std::string token;
    std::string image_url;
    std::string alt_text;
    std::string back_url;
  };

  struct JsTokenEntry {
    std::string token;
    std::string page_html;
    ParsedProxyUrl base_url;
    std::string guest_host;
    std::string upstream_ua;
    bool mobile_headers = false;
    int viewport_px = 390;
    std::string extra_css;
    bool rich_inline = false;
    int handler_id = -1;
  };

  std::string register_image_token(const std::string &image_url,
                                   const std::string &alt_text,
                                   const std::string &back_url);
  std::optional<ImageTokenEntry> lookup_image_token(
      std::string_view token) const;
  std::string register_js_token(JsTokenEntry entry);
  std::optional<JsTokenEntry> lookup_js_token(std::string_view token) const;

  static std::string build_http_response(int status_code,
                                         std::string_view status_text,
                                         std::string_view html_body,
                                         bool head_only = false,
                                         std::string_view upstream_scheme = {},
                                         std::string_view extra_headers = {});
  static std::string build_binary_http_response(
      int status_code, std::string_view status_text,
      std::string_view content_type, std::string_view payload,
      bool head_only = false, std::string_view upstream_scheme = {},
      std::string_view extra_headers = {});
  static std::string build_error_page(int status_code,
                                      std::string_view title,
                                      std::string_view message,
                                      std::string_view back_url = {});

  RetroFetchResponse perform_validated_fetch(
      const std::string &initial_url, const std::string &user_agent,
      bool head_only, std::size_t max_bytes, const DestinationPolicy &policy,
      bool restrict_c64ermu_only, ParsedProxyUrl *final_url,
      int *out_error_status, std::string *out_error_message,
      const std::string &cookie_header = {},
      bool mobile_headers = false) const;

  static RetroFetchResponse fetch_upstream_curl(const RetroFetchRequest &req);

  mutable std::mutex mutex_;
  RetroProxyConfig config_;
  FetchFn custom_fetcher_;
  std::deque<std::string> token_order_;
  std::unordered_map<std::string, ImageTokenEntry> token_map_;
  std::deque<std::string> js_token_order_;
  std::unordered_map<std::string, JsTokenEntry> js_token_map_;
  uint64_t next_token_seq_ = 1;
  std::shared_ptr<std::atomic<std::size_t>> active_fetches_;
};

} // namespace umnet

#endif // C64ERMU_UMNET_RETRO_NET_PROXY_HPP
