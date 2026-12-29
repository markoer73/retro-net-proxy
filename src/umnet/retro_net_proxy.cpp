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
 * @file retro_net_proxy.cpp
 * @brief Implementation of umnet::RetroNetProxy (SSRF-hardened HTTP-to-HTTPS
 *        gateway, Contiki HTML simplifier, clean-room PNG/BMP/GIF/JPEG/SVG
 *        decoders, ASCII/PETSCII art renderer, and Apple App Store
 *        c64ermu.com-only compile-time domain lock).
 */

#include "umnet/retro_net_proxy.hpp"

#include "networking/http_client.hpp"
#include "umnet/ip_address.hpp"
#include "umnet/retro_js_engine.hpp"
#include "utils_helpers/png_loader.hpp"
#include "utils_helpers/util.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <sstream>
#include <thread>
#include <utility>

#if defined(C64ERMU_HAS_LIBWEBP) && C64ERMU_HAS_LIBWEBP
#include <webp/decode.h>
#endif

#if defined(C64ERMU_HAS_STB_IMAGE) && C64ERMU_HAS_STB_IMAGE
#define STBI_NO_STDIO
#define STBI_NO_HDR
#define STBI_NO_LINEAR
#define STB_IMAGE_IMPLEMENTATION
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wall"
#pragma GCC diagnostic ignored "-Wextra"
#endif
#include "stb_image.h"
#ifdef __clang__
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#endif

#if defined(C64ERMU_HAS_NANOSVG) && C64ERMU_HAS_NANOSVG
#define NANOSVG_IMPLEMENTATION
#define NANOSVGRAST_IMPLEMENTATION
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wall"
#pragma GCC diagnostic ignored "-Wextra"
#endif
#include "nanosvg.h"
#include "nanosvgrast.h"
#ifdef __clang__
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(__EMSCRIPTEN__) || (defined(__APPLE__) && defined(TARGET_OS_WATCH) && TARGET_OS_WATCH)
#define C64ERMU_RETRO_PROXY_NO_DNS 1
#define C64ERMU_RETRO_PROXY_HAS_CURL 0
#elif __has_include(<curl/curl.h>)
#include <curl/curl.h>
#define C64ERMU_RETRO_PROXY_NO_DNS 0
#define C64ERMU_RETRO_PROXY_HAS_CURL 1
#else
#define C64ERMU_RETRO_PROXY_NO_DNS 0
#define C64ERMU_RETRO_PROXY_HAS_CURL 0
#endif

#if !C64ERMU_RETRO_PROXY_NO_DNS
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif
#endif

namespace umnet {

namespace {

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string trim_ascii(std::string_view sv) {
  std::size_t b = 0;
  while (b < sv.size() && (sv[b] == ' ' || sv[b] == '\t' || sv[b] == '\r' || sv[b] == '\n')) {
    ++b;
  }
  std::size_t e = sv.size();
  while (e > b && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) {
    --e;
  }
  return std::string(sv.substr(b, e - b));
}

bool contains_ctl_or_crlf(std::string_view sv) {
  for (unsigned char c : sv) {
    if (c < 0x20u || c == 0x7Fu) {
      return true;
    }
  }
  return false;
}

std::string escape_html_ascii(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 16);
  for (unsigned char c : text) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default:
        if (c >= 0x20u && c < 0x7Fu) {
          out.push_back(static_cast<char>(c));
        } else if (c == '\n' || c == '\t') {
          out.push_back(' ');
        }
        break;
    }
  }
  return out;
}

// Transliterate UTF-8 punctuation and Western Latin characters to 7-bit ASCII
// so unmodified Contiki WEBBROWSER renders cleanly without UTF-8 mojibake.
std::string transliterate_utf8_to_ascii(std::string_view in) {
  std::string out;
  out.reserve(in.size());
  for (std::size_t i = 0; i < in.size(); ++i) {
    const uint8_t b0 = static_cast<uint8_t>(in[i]);
    if (b0 < 0x80u) {
      if (b0 == '\r' || b0 == '\n' || b0 == '\t' || (b0 >= 0x20u && b0 < 0x7Fu)) {
        out.push_back(static_cast<char>(b0));
      }
      continue;
    }
    // 2-byte UTF-8 (Latin-1 Supplement U+0080..U+00FF)
    if ((b0 & 0xE0u) == 0xC0u && i + 1 < in.size()) {
      const uint8_t b1 = static_cast<uint8_t>(in[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        ++i;
        switch (cp) {
          case 0x00A0: out.push_back(' '); break;
          case 0x00A9: out += "(c)"; break;
          case 0x00AE: out += "(R)"; break;
          case 0x00AB: out += "<<"; break;
          case 0x00BB: out += ">>"; break;
          case 0x00B7: out.push_back('*'); break;
          case 0x00C0: case 0x00C1: case 0x00C2: case 0x00C3: case 0x00C4: case 0x00C5: out.push_back('A'); break;
          case 0x00C7: out.push_back('C'); break;
          case 0x00C8: case 0x00C9: case 0x00CA: case 0x00CB: out.push_back('E'); break;
          case 0x00CC: case 0x00CD: case 0x00CE: case 0x00CF: out.push_back('I'); break;
          case 0x00D1: out.push_back('N'); break;
          case 0x00D2: case 0x00D3: case 0x00D4: case 0x00D5: case 0x00D6: out.push_back('O'); break;
          case 0x00D9: case 0x00DA: case 0x00DB: case 0x00DC: out.push_back('U'); break;
          case 0x00DF: out += "ss"; break;
          case 0x00E0: case 0x00E1: case 0x00E2: case 0x00E3: case 0x00E4: case 0x00E5: out.push_back('a'); break;
          case 0x00E7: out.push_back('c'); break;
          case 0x00E8: case 0x00E9: case 0x00EA: case 0x00EB: out.push_back('e'); break;
          case 0x00EC: case 0x00ED: case 0x00EE: case 0x00EF: out.push_back('i'); break;
          case 0x00F1: out.push_back('n'); break;
          case 0x00F2: case 0x00F3: case 0x00F4: case 0x00F5: case 0x00F6: out.push_back('o'); break;
          case 0x00F9: case 0x00FA: case 0x00FB: case 0x00FC: out.push_back('u'); break;
          default: out.push_back('?'); break;
        }
        continue;
      }
    }
    // 3-byte UTF-8 (punctuation, TM, bullets, dashes, quotes)
    if ((b0 & 0xF0u) == 0xE0u && i + 2 < in.size()) {
      const uint8_t b1 = static_cast<uint8_t>(in[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(in[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
        i += 2;
        switch (cp) {
          case 0x2013: case 0x2014: case 0x2015: out.push_back('-'); break;
          case 0x2018: case 0x2019: out.push_back('\''); break;
          case 0x201C: case 0x201D: out.push_back('"'); break;
          case 0x2022: out.push_back('*'); break;
          case 0x2026: out += "..."; break;
          case 0x2122: out += "(TM)"; break;
          case 0x2190: out += "<-"; break;
          case 0x2192: out += "->"; break;
          default: break;
        }
        continue;
      }
    }
    // 4-byte UTF-8 (emoji etc.): skip cleanly
    if ((b0 & 0xF8u) == 0xF0u && i + 3 < in.size()) {
      i += 3;
      continue;
    }
  }
  return out;
}

std::string decode_html_entities(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (std::size_t i = 0; i < sv.size(); ++i) {
    if (sv[i] != '&') {
      out.push_back(sv[i]);
      continue;
    }
    const std::size_t semi = sv.find(';', i + 1);
    if (semi == std::string_view::npos || semi - i > 12) {
      out.push_back('&');
      continue;
    }
    const std::string ent = to_lower_ascii(sv.substr(i + 1, semi - i - 1));
    if (ent == "amp") { out.push_back('&'); i = semi; }
    else if (ent == "lt") { out.push_back('<'); i = semi; }
    else if (ent == "gt") { out.push_back('>'); i = semi; }
    else if (ent == "quot") { out.push_back('"'); i = semi; }
    else if (ent == "apos" || ent == "#39") { out.push_back('\''); i = semi; }
    else if (ent == "nbsp" || ent == "#160") { out.push_back(' '); i = semi; }
    else if (ent == "copy" || ent == "#169") { out += "(c)"; i = semi; }
    else if (ent == "trade" || ent == "#8482") { out += "(TM)"; i = semi; }
    else if (ent == "mdash" || ent == "ndash") { out.push_back('-'); i = semi; }
    else if (ent == "bull") { out.push_back('*'); i = semi; }
    else if (!ent.empty() && ent[0] == '#') {
      unsigned long code = 0;
      if (ent.size() > 2 && (ent[1] == 'x' || ent[1] == 'X')) {
        code = std::strtoul(ent.c_str() + 2, nullptr, 16);
      } else {
        code = std::strtoul(ent.c_str() + 1, nullptr, 10);
      }
      if (code >= 0x20 && code < 0x7F) {
        out.push_back(static_cast<char>(code));
      } else if (code == 0x2122) {
        out += "(TM)";
      } else if (code == 0x2014 || code == 0x2013) {
        out.push_back('-');
      } else {
        out.push_back(' ');
      }
      i = semi;
    } else {
      out.push_back('&');
    }
  }
  return out;
}

std::string extract_attr(std::string_view tag_attrs, std::string_view attr_name) {
  const std::string lower_attrs = to_lower_ascii(tag_attrs);
  const std::string needle = to_lower_ascii(attr_name);
  std::size_t pos = 0;
  while (pos < lower_attrs.size()) {
    const std::size_t found = lower_attrs.find(needle, pos);
    if (found == std::string::npos) {
      return {};
    }
    const bool left_ok = (found == 0) ||
        (!std::isalnum(static_cast<unsigned char>(lower_attrs[found - 1])) &&
         lower_attrs[found - 1] != '-' && lower_attrs[found - 1] != '_');
    std::size_t after = found + needle.size();
    while (after < lower_attrs.size() && std::isspace(static_cast<unsigned char>(lower_attrs[after]))) {
      ++after;
    }
    if (!left_ok || after >= lower_attrs.size() || lower_attrs[after] != '=') {
      pos = found + 1;
      continue;
    }
    ++after;
    while (after < tag_attrs.size() && std::isspace(static_cast<unsigned char>(tag_attrs[after]))) {
      ++after;
    }
    if (after >= tag_attrs.size()) {
      return {};
    }
    if (tag_attrs[after] == '"' || tag_attrs[after] == '\'') {
      const char q = tag_attrs[after++];
      const std::size_t end_q = tag_attrs.find(q, after);
      if (end_q == std::string_view::npos) {
        return decode_html_entities(tag_attrs.substr(after));
      }
      return decode_html_entities(tag_attrs.substr(after, end_q - after));
    }
    std::size_t end_v = after;
    while (end_v < tag_attrs.size() &&
           !std::isspace(static_cast<unsigned char>(tag_attrs[end_v])) &&
           tag_attrs[end_v] != '>' && tag_attrs[end_v] != '/') {
      ++end_v;
    }
    return decode_html_entities(tag_attrs.substr(after, end_v - after));
  }
  return {};
}

// ===========================================================================
// Clean-room Image Decoders (Apache 2.0, zero GPL, strict anti-bomb limits)
// ===========================================================================

bool check_image_dims(uint32_t w, uint32_t h, std::string *error) {
  if (w == 0 || h == 0 || w > RetroNetProxy::kMaxImageDimension ||
      h > RetroNetProxy::kMaxImageDimension ||
      static_cast<uint64_t>(w) * static_cast<uint64_t>(h) >
          RetroNetProxy::kMaxImagePixels) {
    if (error) {
      *error = "Image dimensions exceed safety limits";
    }
    return false;
  }
  return true;
}

uint16_t read_le16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t read_le32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t read_be16(const uint8_t *p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

bool decode_bmp_rgba(const uint8_t *data, std::size_t size,
                     DecodedRetroImage *out, std::string *error) {
  if (size < 54 || data[0] != 'B' || data[1] != 'M') {
    if (error) *error = "Invalid BMP header";
    return false;
  }
  const uint32_t pixel_offset = read_le32(data + 10);
  const uint32_t dib_size = read_le32(data + 14);
  if (dib_size < 40 || pixel_offset > size) {
    if (error) *error = "Unsupported BMP DIB header";
    return false;
  }
  const int32_t raw_w = static_cast<int32_t>(read_le32(data + 18));
  const int32_t raw_h = static_cast<int32_t>(read_le32(data + 22));
  const uint16_t planes = read_le16(data + 26);
  const uint16_t bpp = read_le16(data + 28);
  const uint32_t compression = read_le32(data + 30);
  if (raw_w <= 0 || raw_h == 0 || raw_h == std::numeric_limits<int32_t>::min() ||
      planes != 1 || compression != 0 || (bpp != 8 && bpp != 24 && bpp != 32)) {
    if (error) *error = "Unsupported BMP format";
    return false;
  }
  const uint32_t w = static_cast<uint32_t>(raw_w);
  const uint32_t h = static_cast<uint32_t>(raw_h < 0 ? -raw_h : raw_h);
  const bool top_down = (raw_h < 0);
  if (!check_image_dims(w, h, error)) {
    return false;
  }
  const uint64_t bytes_per_pixel = bpp / 8u;
  const uint64_t row_stride = ((static_cast<uint64_t>(w) * bytes_per_pixel) + 3ull) & ~3ull;
  const uint64_t needed = static_cast<uint64_t>(pixel_offset) + row_stride * h;
  if (needed > size) {
    if (error) *error = "Truncated BMP pixel data";
    return false;
  }

  std::array<uint8_t, 256 * 4> palette{};
  if (bpp == 8) {
    const std::size_t pal_off = 14u + dib_size;
    if (pal_off > size) {
      if (error) *error = "Truncated BMP palette";
      return false;
    }
    const std::size_t pal_entries = std::min<std::size_t>(256u, (size - pal_off) / 4u);
    for (std::size_t i = 0; i < pal_entries; ++i) {
      palette[i * 4 + 0] = data[pal_off + i * 4 + 2];
      palette[i * 4 + 1] = data[pal_off + i * 4 + 1];
      palette[i * 4 + 2] = data[pal_off + i * 4 + 0];
      palette[i * 4 + 3] = 255;
    }
  }

  out->width = static_cast<int>(w);
  out->height = static_cast<int>(h);
  out->rgba.assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u, 255u);
  for (uint32_t y = 0; y < h; ++y) {
    const uint32_t dst_y = top_down ? y : (h - 1u - y);
    const uint8_t *src_row = data + pixel_offset + y * row_stride;
    uint8_t *dst_row = out->rgba.data() + static_cast<std::size_t>(dst_y) * w * 4u;
    for (uint32_t x = 0; x < w; ++x) {
      if (bpp == 8) {
        const uint8_t idx = src_row[x];
        dst_row[x * 4 + 0] = palette[idx * 4 + 0];
        dst_row[x * 4 + 1] = palette[idx * 4 + 1];
        dst_row[x * 4 + 2] = palette[idx * 4 + 2];
        dst_row[x * 4 + 3] = 255;
      } else {
        const uint8_t *px = src_row + x * bytes_per_pixel;
        dst_row[x * 4 + 0] = px[2];
        dst_row[x * 4 + 1] = px[1];
        dst_row[x * 4 + 2] = px[0];
        dst_row[x * 4 + 3] = (bpp == 32) ? px[3] : 255u;
      }
    }
  }
  return true;
}

bool decode_gif_rgba(const uint8_t *data, std::size_t size,
                     DecodedRetroImage *out, std::string *error) {
  if (size < 14 ||
      (std::memcmp(data, "GIF87a", 6) != 0 && std::memcmp(data, "GIF89a", 6) != 0)) {
    if (error) *error = "Invalid GIF signature";
    return false;
  }
  const uint16_t screen_w = read_le16(data + 6);
  const uint16_t screen_h = read_le16(data + 8);
  if (!check_image_dims(screen_w, screen_h, error)) {
    return false;
  }
  const uint8_t packed = data[10];
  std::size_t pos = 13;
  std::vector<uint8_t> gct;
  if ((packed & 0x80u) != 0) {
    const std::size_t gct_colors = 1u << ((packed & 0x07u) + 1u);
    const std::size_t gct_bytes = gct_colors * 3u;
    if (pos + gct_bytes > size) {
      if (error) *error = "Truncated GIF global color table";
      return false;
    }
    gct.assign(data + pos, data + pos + gct_bytes);
    pos += gct_bytes;
  }

  int transparent_index = -1;
  while (pos < size) {
    const uint8_t intro = data[pos++];
    if (intro == 0x3B) { // trailer
      break;
    }
    if (intro == 0x21) { // extension
      if (pos >= size) break;
      const uint8_t label = data[pos++];
      if (label == 0xF9 && pos + 5 < size && data[pos] == 4) {
        const uint8_t gce_flags = data[pos + 1];
        if ((gce_flags & 0x01u) != 0) {
          transparent_index = data[pos + 4];
        }
      }
      while (pos < size) {
        const uint8_t sub_len = data[pos++];
        if (sub_len == 0) break;
        if (pos + sub_len > size) {
          if (error) *error = "Truncated GIF extension";
          return false;
        }
        pos += sub_len;
      }
      continue;
    }
    if (intro != 0x2C) {
      continue;
    }
    if (pos + 9 > size) {
      if (error) *error = "Truncated GIF image descriptor";
      return false;
    }
    const uint16_t left = read_le16(data + pos);
    const uint16_t top = read_le16(data + pos + 2);
    const uint16_t img_w = read_le16(data + pos + 4);
    const uint16_t img_h = read_le16(data + pos + 6);
    const uint8_t img_flags = data[pos + 8];
    pos += 9;
    if (img_w == 0 || img_h == 0 ||
        static_cast<uint32_t>(left) + img_w > screen_w ||
        static_cast<uint32_t>(top) + img_h > screen_h) {
      if (error) *error = "Invalid GIF image bounds";
      return false;
    }
    std::vector<uint8_t> lct;
    if ((img_flags & 0x80u) != 0) {
      const std::size_t lct_bytes = (1u << ((img_flags & 0x07u) + 1u)) * 3u;
      if (pos + lct_bytes > size) {
        if (error) *error = "Truncated GIF local color table";
        return false;
      }
      lct.assign(data + pos, data + pos + lct_bytes);
      pos += lct_bytes;
    }
    const std::vector<uint8_t> &ct = lct.empty() ? gct : lct;
    if (ct.empty() || pos >= size) {
      if (error) *error = "Missing GIF color table or LZW header";
      return false;
    }
    const uint8_t min_code_size = data[pos++];
    if (min_code_size < 2 || min_code_size > 8) {
      if (error) *error = "Invalid GIF LZW minimum code size";
      return false;
    }
    std::vector<uint8_t> compressed;
    while (pos < size) {
      const uint8_t sub_len = data[pos++];
      if (sub_len == 0) break;
      if (pos + sub_len > size || compressed.size() + sub_len > RetroNetProxy::kMaxImageFetchBytes) {
        if (error) *error = "Truncated or oversized GIF LZW stream";
        return false;
      }
      compressed.insert(compressed.end(), data + pos, data + pos + sub_len);
      pos += sub_len;
    }

    // LZW decode
    const uint16_t clear_code = static_cast<uint16_t>(1u << min_code_size);
    const uint16_t eoi_code = static_cast<uint16_t>(clear_code + 1u);
    uint16_t next_code = static_cast<uint16_t>(eoi_code + 1u);
    int code_size = min_code_size + 1;
    std::array<int16_t, 4096> prefix{};
    std::array<uint8_t, 4096> suffix{};
    for (uint16_t i = 0; i < clear_code; ++i) {
      prefix[i] = -1;
      suffix[i] = static_cast<uint8_t>(i);
    }

    const std::size_t total_pixels = static_cast<std::size_t>(img_w) * static_cast<std::size_t>(img_h);
    std::vector<uint8_t> indices;
    indices.reserve(total_pixels);
    std::array<uint8_t, 4096> stack{};

    uint32_t bit_buf = 0;
    int bit_count = 0;
    std::size_t byte_pos = 0;
    int prev_code = -1;
    uint8_t first_char = 0;

    auto read_code = [&]() -> int {
      while (bit_count < code_size && byte_pos < compressed.size()) {
        bit_buf |= static_cast<uint32_t>(compressed[byte_pos++]) << bit_count;
        bit_count += 8;
      }
      if (bit_count < code_size) {
        return -1;
      }
      const int code = static_cast<int>(bit_buf & ((1u << code_size) - 1u));
      bit_buf >>= code_size;
      bit_count -= code_size;
      return code;
    };

    while (indices.size() < total_pixels) {
      const int code = read_code();
      if (code < 0 || code == eoi_code) {
        break;
      }
      if (code == clear_code) {
        code_size = min_code_size + 1;
        next_code = static_cast<uint16_t>(eoi_code + 1u);
        prev_code = -1;
        continue;
      }
      int cur = code;
      std::size_t sp = 0;
      if (cur >= next_code) {
        if (cur > next_code || prev_code < 0) {
          if (error) *error = "Corrupt GIF LZW code";
          return false;
        }
        stack[sp++] = first_char;
        cur = prev_code;
      }
      while (cur >= clear_code) {
        if (cur >= 4096 || sp >= 4096) {
          if (error) *error = "GIF LZW stack overflow";
          return false;
        }
        stack[sp++] = suffix[cur];
        cur = prefix[cur];
        if (cur < 0) {
          if (error) *error = "Corrupt GIF LZW chain";
          return false;
        }
      }
      first_char = suffix[cur];
      if (sp >= 4096) {
        if (error) *error = "GIF LZW stack overflow";
        return false;
      }
      stack[sp++] = first_char;
      while (sp > 0 && indices.size() < total_pixels) {
        indices.push_back(stack[--sp]);
      }
      if (prev_code >= 0 && next_code < 4096) {
        prefix[next_code] = static_cast<int16_t>(prev_code);
        suffix[next_code] = first_char;
        ++next_code;
        if (next_code == (1u << code_size) && code_size < 12) {
          ++code_size;
        }
      }
      prev_code = code;
    }

    if (indices.size() < total_pixels) {
      indices.resize(total_pixels, 0);
    }

    out->width = screen_w;
    out->height = screen_h;
    out->rgba.assign(static_cast<std::size_t>(screen_w) * screen_h * 4u, 255u);
    const bool interlaced = (img_flags & 0x40u) != 0;
    const std::size_t max_color = ct.size() / 3u;
    std::vector<uint16_t> row_order;
    row_order.reserve(img_h);
    if (!interlaced) {
      for (uint16_t y = 0; y < img_h; ++y) row_order.push_back(y);
    } else {
      static constexpr int kStarts[4] = {0, 4, 2, 1};
      static constexpr int kSteps[4] = {8, 8, 4, 2};
      for (int p = 0; p < 4; ++p) {
        for (int y = kStarts[p]; y < img_h; y += kSteps[p]) {
          row_order.push_back(static_cast<uint16_t>(y));
        }
      }
    }
    for (uint16_t sy = 0; sy < img_h; ++sy) {
      const uint16_t dy = static_cast<uint16_t>(top + row_order[sy]);
      for (uint16_t sx = 0; sx < img_w; ++sx) {
        const uint8_t idx = indices[static_cast<std::size_t>(sy) * img_w + sx];
        if (static_cast<int>(idx) == transparent_index) {
          continue;
        }
        const std::size_t dst = (static_cast<std::size_t>(dy) * screen_w + (left + sx)) * 4u;
        if (idx < max_color) {
          out->rgba[dst + 0] = ct[idx * 3u + 0];
          out->rgba[dst + 1] = ct[idx * 3u + 1];
          out->rgba[dst + 2] = ct[idx * 3u + 2];
          out->rgba[dst + 3] = 255u;
        }
      }
    }
    return true;
  }

  if (error) *error = "GIF contained no image frame";
  return false;
}

// Clean-room Baseline JPEG (SOF0) decoder (Apache 2.0)
struct JpegHuffTable {
  bool valid = false;
  std::array<int, 17> max_code{};
  std::array<int, 17> val_offset{};
  std::array<uint8_t, 256> values{};
  std::size_t count = 0;
};

struct JpegComp {
  uint8_t id = 0;
  int h_samp = 1;
  int v_samp = 1;
  uint8_t qtable = 0;
  uint8_t dc_table = 0;
  uint8_t ac_table = 0;
  int dc_pred = 0;
};

constexpr std::array<uint8_t, 64> kJpegZigZag = {
    0,  1,  8, 16,  9,  2,  3, 10,
   17, 24, 32, 25, 18, 11,  4,  5,
   12, 19, 26, 33, 40, 48, 41, 34,
   27, 20, 13,  6,  7, 14, 21, 28,
   35, 42, 49, 56, 57, 50, 43, 36,
   29, 22, 15, 23, 30, 37, 44, 51,
   58, 59, 52, 45, 38, 31, 39, 46,
   53, 60, 61, 54, 47, 55, 62, 63};

void jpeg_idct_8x8(const int block[64], uint8_t out[64]) {
  static const auto cos_table = []() {
    std::array<std::array<double, 8>, 8> t{};
    constexpr double kPi = 3.14159265358979323846;
    for (int u = 0; u < 8; ++u) {
      const double cu = (u == 0) ? (1.0 / std::sqrt(2.0)) : 1.0;
      for (int x = 0; x < 8; ++x) {
        t[u][x] = cu * std::cos(((2.0 * x + 1.0) * u * kPi) / 16.0);
      }
    }
    return t;
  }();
  double tmp[64];
  for (int y = 0; y < 8; ++y) {
    for (int x = 0; x < 8; ++x) {
      double s = 0.0;
      for (int u = 0; u < 8; ++u) {
        s += block[y * 8 + u] * cos_table[u][x];
      }
      tmp[y * 8 + x] = s * 0.5;
    }
  }
  for (int x = 0; x < 8; ++x) {
    for (int y = 0; y < 8; ++y) {
      double s = 0.0;
      for (int v = 0; v < 8; ++v) {
        s += tmp[v * 8 + x] * cos_table[v][y];
      }
      const int v = static_cast<int>(std::lround(s * 0.5 + 128.0));
      out[y * 8 + x] = static_cast<uint8_t>(std::clamp(v, 0, 255));
    }
  }
}

bool decode_jpeg_rgba(const uint8_t *data, std::size_t size,
                      DecodedRetroImage *out, std::string *error) {
  if (size < 4 || data[0] != 0xFF || data[1] != 0xD8) {
    if (error) *error = "Invalid JPEG SOI marker";
    return false;
  }
  std::array<std::array<uint16_t, 64>, 4> qtables{};
  std::array<bool, 4> qvalid{};
  std::array<JpegHuffTable, 4> dc_huff{};
  std::array<JpegHuffTable, 4> ac_huff{};
  std::vector<JpegComp> comps;
  uint32_t width = 0, height = 0;
  uint16_t restart_interval = 0;
  std::size_t pos = 2;
  std::size_t scan_start = 0;

  while (pos + 2 <= size) {
    if (data[pos] != 0xFF) {
      ++pos;
      continue;
    }
    while (pos < size && data[pos] == 0xFF) ++pos;
    if (pos >= size) break;
    const uint8_t marker = data[pos++];
    if (marker == 0xD9) break;
    if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7) || marker == 0x01) {
      continue;
    }
    if (pos + 2 > size) {
      if (error) *error = "Truncated JPEG marker";
      return false;
    }
    const uint16_t seg_len = read_be16(data + pos);
    if (seg_len < 2 || pos + seg_len > size) {
      if (error) *error = "Invalid JPEG segment length";
      return false;
    }
    const uint8_t *seg = data + pos + 2;
    const std::size_t seg_data_len = seg_len - 2;
    pos += seg_len;

    if (marker == 0xDB) { // DQT
      std::size_t p = 0;
      while (p < seg_data_len) {
        const uint8_t pq_tq = seg[p++];
        const int prec = (pq_tq >> 4) & 0x0F;
        const int tq = pq_tq & 0x0F;
        if (tq >= 4 || (prec != 0 && prec != 1)) {
          if (error) *error = "Invalid JPEG DQT";
          return false;
        }
        const std::size_t need = (prec == 0) ? 64u : 128u;
        if (p + need > seg_data_len) {
          if (error) *error = "Truncated JPEG DQT";
          return false;
        }
        for (int i = 0; i < 64; ++i) {
          qtables[tq][i] = (prec == 0) ? seg[p + i] : read_be16(seg + p + i * 2);
        }
        qvalid[tq] = true;
        p += need;
      }
    } else if (marker == 0xC4) { // DHT
      std::size_t p = 0;
      while (p < seg_data_len) {
        if (p + 17 > seg_data_len) {
          if (error) *error = "Truncated JPEG DHT";
          return false;
        }
        const uint8_t tc_th = seg[p++];
        const int tc = (tc_th >> 4) & 0x0F;
        const int th = tc_th & 0x0F;
        if ((tc != 0 && tc != 1) || th >= 4) {
          if (error) *error = "Invalid JPEG DHT table id";
          return false;
        }
        std::array<uint8_t, 16> counts{};
        std::size_t total = 0;
        for (int i = 0; i < 16; ++i) {
          counts[i] = seg[p++];
          total += counts[i];
        }
        if (total > 256 || p + total > seg_data_len) {
          if (error) *error = "Invalid JPEG DHT symbol count";
          return false;
        }
        JpegHuffTable &ht = (tc == 0) ? dc_huff[th] : ac_huff[th];
        ht.valid = true;
        ht.count = total;
        for (std::size_t i = 0; i < total; ++i) {
          ht.values[i] = seg[p++];
        }
        int code = 0;
        int idx = 0;
        for (int bits = 1; bits <= 16; ++bits) {
          ht.val_offset[bits] = idx - code;
          code += counts[bits - 1];
          ht.max_code[bits] = (counts[bits - 1] == 0) ? -1 : (code - 1);
          idx += counts[bits - 1];
          code <<= 1;
        }
      }
    } else if (marker == 0xC0) { // SOF0 Baseline DCT
      if (seg_data_len < 6) {
        if (error) *error = "Truncated JPEG SOF0";
        return false;
      }
      if (seg[0] != 8) {
        if (error) *error = "Unsupported JPEG precision";
        return false;
      }
      height = read_be16(seg + 1);
      width = read_be16(seg + 3);
      const uint8_t nf = seg[5];
      if (!check_image_dims(width, height, error) || (nf != 1 && nf != 3) ||
          seg_data_len < static_cast<std::size_t>(6 + nf * 3)) {
        if (error) *error = "Unsupported JPEG SOF0 components";
        return false;
      }
      comps.clear();
      for (int i = 0; i < nf; ++i) {
        JpegComp c;
        c.id = seg[6 + i * 3];
        c.h_samp = (seg[7 + i * 3] >> 4) & 0x0F;
        c.v_samp = seg[7 + i * 3] & 0x0F;
        c.qtable = seg[8 + i * 3];
        if (c.h_samp < 1 || c.h_samp > 2 || c.v_samp < 1 || c.v_samp > 2 || c.qtable >= 4) {
          if (error) *error = "Unsupported JPEG sampling factor";
          return false;
        }
        comps.push_back(c);
      }
    } else if (marker == 0xC2) { // Progressive JPEG not supported in tiny decoder
      if (error) *error = "Progressive JPEG not supported";
      return false;
    } else if (marker == 0xDD) { // DRI
      if (seg_data_len >= 2) {
        restart_interval = read_be16(seg);
      }
    } else if (marker == 0xDA) { // SOS
      if (comps.empty() || seg_data_len < 1 + comps.size() * 2) {
        if (error) *error = "Invalid JPEG SOS";
        return false;
      }
      const uint8_t ns = seg[0];
      if (ns != comps.size()) {
        if (error) *error = "Unsupported multi-scan JPEG";
        return false;
      }
      for (int i = 0; i < ns; ++i) {
        const uint8_t cid = seg[1 + i * 2];
        const uint8_t td_ta = seg[2 + i * 2];
        for (auto &c : comps) {
          if (c.id == cid) {
            c.dc_table = (td_ta >> 4) & 0x0F;
            c.ac_table = td_ta & 0x0F;
          }
        }
      }
      scan_start = pos;
      break;
    }
  }

  if (scan_start == 0 || comps.empty()) {
    if (error) *error = "Incomplete JPEG stream";
    return false;
  }
  int max_h = 1, max_v = 1;
  for (const auto &c : comps) {
    if (!qvalid[c.qtable] || c.dc_table >= 4 || c.ac_table >= 4 ||
        !dc_huff[c.dc_table].valid || !ac_huff[c.ac_table].valid) {
      if (error) *error = "Missing JPEG quantization/Huffman table";
      return false;
    }
    max_h = std::max(max_h, c.h_samp);
    max_v = std::max(max_v, c.v_samp);
  }

  std::size_t s_pos = scan_start;
  uint32_t bit_buf = 0;
  int bit_cnt = 0;

  auto next_bit = [&]() -> int {
    if (bit_cnt == 0) {
      if (s_pos >= size) return -1;
      uint8_t b = data[s_pos++];
      if (b == 0xFF) {
        while (s_pos < size && data[s_pos] == 0xFF) ++s_pos;
        if (s_pos >= size) return -1;
        const uint8_t nxt = data[s_pos++];
        if (nxt != 0x00) {
          return -1;
        }
      }
      bit_buf = b;
      bit_cnt = 8;
    }
    --bit_cnt;
    return static_cast<int>((bit_buf >> bit_cnt) & 1u);
  };

  auto read_bits = [&](int n) -> int {
    int val = 0;
    for (int i = 0; i < n; ++i) {
      const int b = next_bit();
      if (b < 0) return -1;
      val = (val << 1) | b;
    }
    return val;
  };

  auto decode_huff = [&](const JpegHuffTable &ht) -> int {
    int code = 0;
    for (int bits = 1; bits <= 16; ++bits) {
      const int b = next_bit();
      if (b < 0) return -1;
      code = (code << 1) | b;
      if (ht.max_code[bits] >= 0 && code <= ht.max_code[bits]) {
        const int idx = code + ht.val_offset[bits];
        if (idx < 0 || static_cast<std::size_t>(idx) >= ht.count) return -1;
        return ht.values[static_cast<std::size_t>(idx)];
      }
    }
    return -1;
  };

  auto extend_sign = [](int v, int t) -> int {
    if (t == 0) return 0;
    const int vt = 1 << (t - 1);
    return (v < vt) ? (v + (-1 << t) + 1) : v;
  };

  const int mcu_w = max_h * 8;
  const int mcu_h = max_v * 8;
  const int mcus_x = static_cast<int>((width + mcu_w - 1) / mcu_w);
  const int mcus_y = static_cast<int>((height + mcu_h - 1) / mcu_h);

  out->width = static_cast<int>(width);
  out->height = static_cast<int>(height);
  out->rgba.assign(static_cast<std::size_t>(width) * height * 4u, 255u);

  int mcu_count = 0;
  for (int my = 0; my < mcus_y; ++my) {
    for (int mx = 0; mx < mcus_x; ++mx) {
      if (restart_interval > 0 && mcu_count > 0 && (mcu_count % restart_interval) == 0) {
        bit_cnt = 0;
        for (auto &c : comps) c.dc_pred = 0;
        while (s_pos + 1 < size && !(data[s_pos] == 0xFF && data[s_pos + 1] >= 0xD0 && data[s_pos + 1] <= 0xD7)) {
          ++s_pos;
        }
        if (s_pos + 1 < size) s_pos += 2;
      }
      ++mcu_count;

      std::array<std::array<uint8_t, 256>, 3> plane{};
      for (std::size_t ci = 0; ci < comps.size(); ++ci) {
        JpegComp &c = comps[ci];
        for (int vy = 0; vy < c.v_samp; ++vy) {
          for (int hx = 0; hx < c.h_samp; ++hx) {
            int coeffs[64] = {};
            const int s = decode_huff(dc_huff[c.dc_table]);
            if (s < 0 || s > 15) {
              if (error) *error = "Corrupt JPEG DC symbol";
              return false;
            }
            const int diff = (s == 0) ? 0 : extend_sign(read_bits(s), s);
            c.dc_pred += diff;
            coeffs[0] = c.dc_pred * qtables[c.qtable][0];
            for (int k = 1; k < 64;) {
              const int rs = decode_huff(ac_huff[c.ac_table]);
              if (rs < 0) {
                if (error) *error = "Corrupt JPEG AC symbol";
                return false;
              }
              if (rs == 0) break;
              const int run = (rs >> 4) & 0x0F;
              const int sz = rs & 0x0F;
              if (rs == 0xF0) {
                k += 16;
                continue;
              }
              k += run;
              if (k >= 64) break;
              const int v = extend_sign(read_bits(sz), sz);
              coeffs[kJpegZigZag[k]] = v * qtables[c.qtable][k];
              ++k;
            }
            uint8_t blk[64];
            jpeg_idct_8x8(coeffs, blk);
            for (int by = 0; by < 8; ++by) {
              for (int bx = 0; bx < 8; ++bx) {
                plane[ci][(vy * 8 + by) * 16 + (hx * 8 + bx)] = blk[by * 8 + bx];
              }
            }
          }
        }
      }

      for (int py = 0; py < mcu_h; ++py) {
        const uint32_t iy = static_cast<uint32_t>(my * mcu_h + py);
        if (iy >= height) break;
        for (int px = 0; px < mcu_w; ++px) {
          const uint32_t ix = static_cast<uint32_t>(mx * mcu_w + px);
          if (ix >= width) break;
          auto sample = [&](std::size_t ci) -> uint8_t {
            const int sx = (px * comps[ci].h_samp) / max_h;
            const int sy = (py * comps[ci].v_samp) / max_v;
            return plane[ci][sy * 16 + sx];
          };
          uint8_t r, g, b;
          if (comps.size() == 1) {
            r = g = b = sample(0);
          } else {
            const double Y = sample(0);
            const double Cb = sample(1) - 128.0;
            const double Cr = sample(2) - 128.0;
            r = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y + 1.402 * Cr)), 0, 255));
            g = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y - 0.344136 * Cb - 0.714136 * Cr)), 0, 255));
            b = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y + 1.772 * Cb)), 0, 255));
          }
          const std::size_t dst = (static_cast<std::size_t>(iy) * width + ix) * 4u;
          out->rgba[dst + 0] = r;
          out->rgba[dst + 1] = g;
          out->rgba[dst + 2] = b;
          out->rgba[dst + 3] = 255u;
        }
      }
    }
  }
  return true;
}

// Clean-room safe SVG rasterizer (rejects DOCTYPE/ENTITY XXE fail-closed)
bool parse_svg_color(std::string_view s, uint8_t *r, uint8_t *g, uint8_t *b, bool *none) {
  const std::string c = to_lower_ascii(trim_ascii(s));
  *none = false;
  if (c.empty() || c == "none" || c == "transparent") {
    *none = true;
    return true;
  }
  if (c[0] == '#') {
    if (c.size() == 4) {
      auto hex = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
        return 0;
      };
      *r = static_cast<uint8_t>(hex(c[1]) * 17);
      *g = static_cast<uint8_t>(hex(c[2]) * 17);
      *b = static_cast<uint8_t>(hex(c[3]) * 17);
      return true;
    }
    if (c.size() >= 7) {
      const unsigned long v = std::strtoul(c.substr(1, 6).c_str(), nullptr, 16);
      *r = static_cast<uint8_t>((v >> 16) & 0xFFu);
      *g = static_cast<uint8_t>((v >> 8) & 0xFFu);
      *b = static_cast<uint8_t>(v & 0xFFu);
      return true;
    }
  }
  if (c == "black") { *r = 0; *g = 0; *b = 0; return true; }
  if (c == "white") { *r = 255; *g = 255; *b = 255; return true; }
  if (c == "red") { *r = 220; *g = 40; *b = 40; return true; }
  if (c == "green") { *r = 40; *g = 180; *b = 60; return true; }
  if (c == "blue") { *r = 60; *g = 90; *b = 220; return true; }
  if (c == "yellow") { *r = 240; *g = 220; *b = 50; return true; }
  if (c == "cyan") { *r = 80; *g = 220; *b = 230; return true; }
  if (c == "gray" || c == "grey") { *r = 128; *g = 128; *b = 128; return true; }
  *r = 64; *g = 64; *b = 64;
  return true;
}

double parse_svg_num(std::string_view s, double fallback = 0.0) {
  const std::string t = trim_ascii(s);
  if (t.empty()) return fallback;
  char *end = nullptr;
  const double v = std::strtod(t.c_str(), &end);
  return (end == t.c_str() || !std::isfinite(v)) ? fallback : v;
}

bool decode_svg_rgba(const uint8_t *data, std::size_t size,
                     DecodedRetroImage *out, std::string *error) {
  if (size == 0 || size > RetroNetProxy::kMaxSvgBytes) {
    if (error) *error = "SVG empty or exceeds 256 KiB cap";
    return false;
  }
  std::string_view text(reinterpret_cast<const char *>(data), size);
  const std::string lower = to_lower_ascii(text);
  // Fail-closed XXE / Billion-Laughs rejection
  if (lower.find("<!doctype") != std::string::npos ||
      lower.find("<!entity") != std::string::npos) {
    if (error) *error = "SVG DOCTYPE/ENTITY rejected for security";
    return false;
  }
  const std::size_t svg_pos = lower.find("<svg");
  if (svg_pos == std::string::npos) {
    if (error) *error = "Missing <svg> root element";
    return false;
  }
  const std::size_t svg_end = text.find('>', svg_pos);
  if (svg_end == std::string_view::npos) {
    if (error) *error = "Malformed <svg> tag";
    return false;
  }
  const std::string_view svg_attrs = text.substr(svg_pos + 4, svg_end - (svg_pos + 4));
  double vb_x = 0.0, vb_y = 0.0, vb_w = 0.0, vb_h = 0.0;
  const std::string viewbox = extract_attr(svg_attrs, "viewbox");
  if (!viewbox.empty()) {
    std::string norm = viewbox;
    for (char &ch : norm) {
      if (ch == ',') ch = ' ';
    }
    std::istringstream iss(norm);
    iss >> vb_x >> vb_y >> vb_w >> vb_h;
  }
  double w = parse_svg_num(extract_attr(svg_attrs, "width"), vb_w > 0 ? vb_w : 128.0);
  double h = parse_svg_num(extract_attr(svg_attrs, "height"), vb_h > 0 ? vb_h : 128.0);
  if (vb_w <= 0.0) vb_w = (w > 0.0 ? w : 128.0);
  if (vb_h <= 0.0) vb_h = (h > 0.0 ? h : 128.0);
  if (w <= 0.0) w = vb_w;
  if (h <= 0.0) h = vb_h;

  // Rasterize cleanly onto a bounded <= 256x256 canvas preserving aspect ratio
  const double max_dim = 160.0;
  const double scale_out = std::min(1.0, max_dim / std::max(w, h));
  const int cw = std::clamp(static_cast<int>(std::lround(w * scale_out)), 8, 256);
  const int ch = std::clamp(static_cast<int>(std::lround(h * scale_out)), 8, 256);
  const double sx = static_cast<double>(cw) / vb_w;
  const double sy = static_cast<double>(ch) / vb_h;

  out->width = cw;
  out->height = ch;
  out->rgba.assign(static_cast<std::size_t>(cw) * ch * 4u, 255u); // white bg

  auto plot = [&](int x, int y, uint8_t r, uint8_t g, uint8_t b) {
    if (x < 0 || y < 0 || x >= cw || y >= ch) return;
    const std::size_t off = (static_cast<std::size_t>(y) * cw + x) * 4u;
    out->rgba[off + 0] = r;
    out->rgba[off + 1] = g;
    out->rgba[off + 2] = b;
    out->rgba[off + 3] = 255u;
  };

  auto draw_line = [&](double x0, double y0, double x1, double y1, uint8_t r, uint8_t g, uint8_t b) {
    const int ix0 = static_cast<int>(std::lround((x0 - vb_x) * sx));
    const int iy0 = static_cast<int>(std::lround((y0 - vb_y) * sy));
    const int ix1 = static_cast<int>(std::lround((x1 - vb_x) * sx));
    const int iy1 = static_cast<int>(std::lround((y1 - vb_y) * sy));
    const int steps = std::max(1, std::max(std::abs(ix1 - ix0), std::abs(iy1 - iy0)));
    for (int i = 0; i <= steps; ++i) {
      const double t = static_cast<double>(i) / steps;
      plot(static_cast<int>(std::lround(ix0 + (ix1 - ix0) * t)),
           static_cast<int>(std::lround(iy0 + (iy1 - iy0) * t)), r, g, b);
    }
  };

  std::size_t pos = svg_end + 1;
  std::size_t elements = 0;
  while (pos < text.size() && elements < RetroNetProxy::kMaxSvgElements) {
    const std::size_t lt = text.find('<', pos);
    if (lt == std::string_view::npos) break;
    const std::size_t gt = text.find('>', lt + 1);
    if (gt == std::string_view::npos) break;
    pos = gt + 1;
    const std::string_view tag_raw = text.substr(lt + 1, gt - lt - 1);
    if (tag_raw.empty() || tag_raw[0] == '/' || tag_raw[0] == '!' || tag_raw[0] == '?') {
      continue;
    }
    ++elements;
    std::size_t sp = 0;
    while (sp < tag_raw.size() && !std::isspace(static_cast<unsigned char>(tag_raw[sp])) && tag_raw[sp] != '/') {
      ++sp;
    }
    const std::string tag = to_lower_ascii(tag_raw.substr(0, sp));
    const std::string_view attrs = tag_raw.substr(sp);
    uint8_t fr = 0, fg = 0, fb = 0;
    bool fill_none = false;
    const std::string fill_attr = extract_attr(attrs, "fill");
    parse_svg_color(fill_attr.empty() ? "black" : fill_attr, &fr, &fg, &fb, &fill_none);
    uint8_t sr = 0, sg = 0, sb = 0;
    bool stroke_none = true;
    const std::string stroke_attr = extract_attr(attrs, "stroke");
    if (!stroke_attr.empty()) {
      parse_svg_color(stroke_attr, &sr, &sg, &sb, &stroke_none);
    }

    if (tag == "rect") {
      const double rx = parse_svg_num(extract_attr(attrs, "x"), 0.0);
      const double ry = parse_svg_num(extract_attr(attrs, "y"), 0.0);
      const double rw = parse_svg_num(extract_attr(attrs, "width"), 0.0);
      const double rh = parse_svg_num(extract_attr(attrs, "height"), 0.0);
      if (!fill_none && rw > 0.0 && rh > 0.0) {
        const int x0 = std::max(0, static_cast<int>(std::floor((rx - vb_x) * sx)));
        const int y0 = std::max(0, static_cast<int>(std::floor((ry - vb_y) * sy)));
        const int x1 = std::min(cw, static_cast<int>(std::ceil((rx + rw - vb_x) * sx)));
        const int y1 = std::min(ch, static_cast<int>(std::ceil((ry + rh - vb_y) * sy)));
        for (int y = y0; y < y1; ++y) {
          for (int x = x0; x < x1; ++x) {
            plot(x, y, fr, fg, fb);
          }
        }
      }
      if (!stroke_none && rw > 0.0 && rh > 0.0) {
        draw_line(rx, ry, rx + rw, ry, sr, sg, sb);
        draw_line(rx + rw, ry, rx + rw, ry + rh, sr, sg, sb);
        draw_line(rx + rw, ry + rh, rx, ry + rh, sr, sg, sb);
        draw_line(rx, ry + rh, rx, ry, sr, sg, sb);
      }
    } else if (tag == "circle" || tag == "ellipse") {
      const double cx = parse_svg_num(extract_attr(attrs, "cx"), 0.0);
      const double cy = parse_svg_num(extract_attr(attrs, "cy"), 0.0);
      const double rx = (tag == "circle") ? parse_svg_num(extract_attr(attrs, "r"), 0.0)
                                          : parse_svg_num(extract_attr(attrs, "rx"), 0.0);
      const double ry = (tag == "circle") ? rx : parse_svg_num(extract_attr(attrs, "ry"), 0.0);
      if (rx > 0.0 && ry > 0.0) {
        const int x0 = std::max(0, static_cast<int>(std::floor((cx - rx - vb_x) * sx)));
        const int y0 = std::max(0, static_cast<int>(std::floor((cy - ry - vb_y) * sy)));
        const int x1 = std::min(cw - 1, static_cast<int>(std::ceil((cx + rx - vb_x) * sx)));
        const int y1 = std::min(ch - 1, static_cast<int>(std::ceil((cy + ry - vb_y) * sy)));
        for (int y = y0; y <= y1; ++y) {
          const double vy = (static_cast<double>(y) + 0.5) / sy + vb_y;
          const double dy = (vy - cy) / ry;
          for (int x = x0; x <= x1; ++x) {
            const double vx = (static_cast<double>(x) + 0.5) / sx + vb_x;
            const double dx = (vx - cx) / rx;
            const double d2 = dx * dx + dy * dy;
            if (!fill_none && d2 <= 1.0) {
              plot(x, y, fr, fg, fb);
            } else if (!stroke_none && std::abs(d2 - 1.0) <= 0.15) {
              plot(x, y, sr, sg, sb);
            }
          }
        }
      }
    } else if (tag == "line") {
      const double x1 = parse_svg_num(extract_attr(attrs, "x1"), 0.0);
      const double y1 = parse_svg_num(extract_attr(attrs, "y1"), 0.0);
      const double x2 = parse_svg_num(extract_attr(attrs, "x2"), 0.0);
      const double y2 = parse_svg_num(extract_attr(attrs, "y2"), 0.0);
      draw_line(x1, y1, x2, y2, stroke_none ? fr : sr, stroke_none ? fg : sg, stroke_none ? fb : sb);
    } else if (tag == "polygon" || tag == "polyline") {
      std::string pts = extract_attr(attrs, "points");
      for (char &ch_p : pts) {
        if (ch_p == ',') ch_p = ' ';
      }
      std::istringstream iss(pts);
      std::vector<std::pair<double, double>> poly;
      double px = 0.0, py = 0.0;
      while (iss >> px >> py && poly.size() < 256) {
        poly.emplace_back(px, py);
      }
      for (std::size_t i = 1; i < poly.size(); ++i) {
        draw_line(poly[i - 1].first, poly[i - 1].second, poly[i].first, poly[i].second,
                  stroke_none ? fr : sr, stroke_none ? fg : sg, stroke_none ? fb : sb);
      }
      if (tag == "polygon" && poly.size() >= 3) {
        draw_line(poly.back().first, poly.back().second, poly.front().first, poly.front().second,
                  stroke_none ? fr : sr, stroke_none ? fg : sg, stroke_none ? fb : sb);
        if (!fill_none) {
          // Scanline fill
          for (int y = 0; y < ch; ++y) {
            const double vy = (static_cast<double>(y) + 0.5) / sy + vb_y;
            std::vector<double> xs;
            for (std::size_t i = 0; i < poly.size(); ++i) {
              const auto &a = poly[i];
              const auto &b = poly[(i + 1) % poly.size()];
              if ((a.second <= vy && b.second > vy) || (b.second <= vy && a.second > vy)) {
                xs.push_back(a.first + (vy - a.second) * (b.first - a.first) / (b.second - a.second));
              }
            }
            std::sort(xs.begin(), xs.end());
            for (std::size_t i = 0; i + 1 < xs.size(); i += 2) {
              const int x0 = std::max(0, static_cast<int>(std::floor((xs[i] - vb_x) * sx)));
              const int x1 = std::min(cw - 1, static_cast<int>(std::ceil((xs[i + 1] - vb_x) * sx)));
              for (int x = x0; x <= x1; ++x) plot(x, y, fr, fg, fb);
            }
          }
        }
      }
    } else if (tag == "path") {
      // Basic M/L/H/V/Z path stroke outline
      const std::string d = extract_attr(attrs, "d");
      double cx = 0.0, cy = 0.0, sx0 = 0.0, sy0 = 0.0;
      char cmd = 0;
      std::size_t i = 0;
      auto skip_ws = [&]() {
        while (i < d.size() && (std::isspace(static_cast<unsigned char>(d[i])) || d[i] == ',')) ++i;
      };
      auto read_num = [&](double *v) -> bool {
        skip_ws();
        if (i >= d.size()) return false;
        char *end = nullptr;
        *v = std::strtod(d.c_str() + i, &end);
        if (end == d.c_str() + i || !std::isfinite(*v)) return false;
        i = static_cast<std::size_t>(end - d.c_str());
        return true;
      };
      const uint8_t lr = stroke_none ? fr : sr;
      const uint8_t lg = stroke_none ? fg : sg;
      const uint8_t lb = stroke_none ? fb : sb;
      while (i < d.size()) {
        skip_ws();
        if (i >= d.size()) break;
        if (std::isalpha(static_cast<unsigned char>(d[i]))) {
          cmd = d[i++];
        }
        if (cmd == 'Z' || cmd == 'z') {
          draw_line(cx, cy, sx0, sy0, lr, lg, lb);
          cx = sx0; cy = sy0;
          cmd = 0;
          continue;
        }
        double a = 0.0, b = 0.0;
        if (cmd == 'M' || cmd == 'm') {
          if (!read_num(&a) || !read_num(&b)) break;
          cx = (cmd == 'm') ? cx + a : a;
          cy = (cmd == 'm') ? cy + b : b;
          sx0 = cx; sy0 = cy;
          cmd = (cmd == 'm') ? 'l' : 'L';
        } else if (cmd == 'L' || cmd == 'l') {
          if (!read_num(&a) || !read_num(&b)) break;
          const double nx = (cmd == 'l') ? cx + a : a;
          const double ny = (cmd == 'l') ? cy + b : b;
          draw_line(cx, cy, nx, ny, lr, lg, lb);
          cx = nx; cy = ny;
        } else if (cmd == 'H' || cmd == 'h') {
          if (!read_num(&a)) break;
          const double nx = (cmd == 'h') ? cx + a : a;
          draw_line(cx, cy, nx, cy, lr, lg, lb);
          cx = nx;
        } else if (cmd == 'V' || cmd == 'v') {
          if (!read_num(&a)) break;
          const double ny = (cmd == 'v') ? cy + a : a;
          draw_line(cx, cy, cx, ny, lr, lg, lb);
          cy = ny;
        } else {
          // Skip unknown curve parameter gracefully
          if (!read_num(&a)) ++i;
        }
      }
    }
  }
  return true;
}

#if !C64ERMU_RETRO_PROXY_NO_DNS
bool resolve_and_validate_host(const std::string &host, uint16_t port,
                               const DestinationPolicy &policy,
                               std::string *out_pinned_ip,
                               std::string *out_reason) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *res = nullptr;
  const std::string port_str = std::to_string(port);
  const int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
  if (rc != 0 || res == nullptr) {
    if (out_reason) *out_reason = "DNS resolution failed";
    return false;
  }

  std::string first_allowed_ip;
  bool any_found = false;
  for (addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET) {
      any_found = true;
      const auto *sin = reinterpret_cast<const sockaddr_in *>(ai->ai_addr);
      const uint32_t ip_hbo = ntohl(sin->sin_addr.s_addr);
      if (!policy.address_allows(Ipv4Address(ip_hbo))) {
        ::freeaddrinfo(res);
        if (out_reason) *out_reason = "Resolved IPv4 address blocked by destination policy";
        return false;
      }
      if (first_allowed_ip.empty()) {
        char buf[INET_ADDRSTRLEN] = {};
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) {
          first_allowed_ip = buf;
        }
      }
    } else if (ai->ai_family == AF_INET6) {
      any_found = true;
      const auto *sin6 = reinterpret_cast<const sockaddr_in6 *>(ai->ai_addr);
      char buf[INET6_ADDRSTRLEN] = {};
      if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) == nullptr) {
        ::freeaddrinfo(res);
        if (out_reason) *out_reason = "Invalid IPv6 address from resolver";
        return false;
      }
      const auto v6 = Ipv6Address::parse(buf);
      if (!v6 || !policy.address_allows(*v6)) {
        ::freeaddrinfo(res);
        if (out_reason) *out_reason = "Resolved IPv6 address blocked by destination policy";
        return false;
      }
      if (first_allowed_ip.empty()) {
        first_allowed_ip = buf;
      }
    }
  }
  ::freeaddrinfo(res);

  if (!any_found || first_allowed_ip.empty()) {
    if (out_reason) *out_reason = "No routable IP address found";
    return false;
  }
  if (out_pinned_ip) {
    *out_pinned_ip = first_allowed_ip;
  }
  return true;
}
#endif

#if C64ERMU_RETRO_PROXY_HAS_CURL
struct CurlBodyCapture {
  std::string *body = nullptr;
  std::size_t max_bytes = 0;
  bool truncated = false;
};

size_t retro_curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
  auto *cap = static_cast<CurlBodyCapture *>(userdata);
  if (!cap || !cap->body) return 0;
  if (size != 0 && nmemb > std::numeric_limits<size_t>::max() / size) {
    cap->truncated = true;
    return 0;
  }
  const size_t total = size * nmemb;
  if (cap->body->size() >= cap->max_bytes) {
    cap->truncated = true;
    return 0;
  }
  const size_t avail = cap->max_bytes - cap->body->size();
  const size_t take = std::min(total, avail);
  cap->body->append(static_cast<const char *>(ptr), take);
  if (take < total) {
    cap->truncated = true;
    return 0;
  }
  return total;
}

struct CurlHeaderCapture {
  std::string content_type;
  std::string location;
  std::vector<std::string> set_cookies;
};

size_t retro_curl_header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
  auto *hdr = static_cast<CurlHeaderCapture *>(userdata);
  const size_t total = size * nitems;
  if (!hdr || total == 0) return total;
  const std::string_view line(buffer, total);
  const std::size_t colon = line.find(':');
  if (colon != std::string_view::npos) {
    const std::string key = to_lower_ascii(trim_ascii(line.substr(0, colon)));
    const std::string val = trim_ascii(line.substr(colon + 1));
    if (key == "content-type") {
      hdr->content_type = val;
    } else if (key == "location") {
      hdr->location = val;
    } else if (key == "set-cookie" &&
               hdr->set_cookies.size() < RetroNetProxy::kMaxSetCookies &&
               !val.empty() && val.size() <= 256 && !contains_ctl_or_crlf(val)) {
      hdr->set_cookies.push_back(val);
    }
  }
  return total;
}
#endif

} // namespace

// ===========================================================================
// Enum helpers
// ===========================================================================

RetroImageMode parse_retro_image_mode(std::string_view token, bool *valid) {
  const std::string lower = to_lower_ascii(trim_ascii(token));
  if (valid) *valid = true;
  if (lower == "off" || lower == "none" || lower == "alt" || lower == "0") {
    return RetroImageMode::kOff;
  }
  if (lower == "ascii" || lower == "1") {
    return RetroImageMode::kAscii;
  }
  if (lower == "petscii" || lower == "2") {
    return RetroImageMode::kPetscii;
  }
  if (valid) *valid = false;
  return RetroImageMode::kAscii;
}

const char *retro_image_mode_label(RetroImageMode mode) {
  switch (mode) {
    case RetroImageMode::kOff: return "Off";
    case RetroImageMode::kAscii: return "ASCII";
    case RetroImageMode::kPetscii: return "PETSCII";
  }
  return "ASCII";
}

const char *retro_image_mode_cfg_value(RetroImageMode mode) {
  switch (mode) {
    case RetroImageMode::kOff: return "off";
    case RetroImageMode::kAscii: return "ascii";
    case RetroImageMode::kPetscii: return "petscii";
  }
  return "ascii";
}

RetroUserAgentMode parse_retro_user_agent_mode(std::string_view token,
                                               bool *valid) {
  const std::string lower = to_lower_ascii(trim_ascii(token));
  if (valid) *valid = true;
  if (lower.empty() || lower == "breadsurf" || lower == "c64" || lower == "default") {
    return RetroUserAgentMode::kBreadSurf;
  }
  if (lower == "mobile" || lower == "phone" || lower == "android" || lower == "ios") {
    return RetroUserAgentMode::kMobile;
  }
  if (lower == "desktop" || lower == "pc" || lower == "chrome") {
    return RetroUserAgentMode::kDesktop;
  }
  if (valid) *valid = false;
  return RetroUserAgentMode::kBreadSurf;
}

const char *retro_user_agent_mode_label(RetroUserAgentMode mode) {
  switch (mode) {
    case RetroUserAgentMode::kBreadSurf: return "BreadSurf";
    case RetroUserAgentMode::kMobile: return "Mobile";
    case RetroUserAgentMode::kDesktop: return "Desktop";
  }
  return "BreadSurf";
}

const char *retro_user_agent_mode_cfg_value(RetroUserAgentMode mode) {
  switch (mode) {
    case RetroUserAgentMode::kBreadSurf: return "breadsurf";
    case RetroUserAgentMode::kMobile: return "mobile";
    case RetroUserAgentMode::kDesktop: return "desktop";
  }
  return "breadsurf";
}

RetroJsMode parse_retro_js_mode(std::string_view token, bool *valid) {
  const std::string lower = to_lower_ascii(trim_ascii(token));
  if (valid) *valid = true;
  if (lower == "off" || lower == "none" || lower == "0" || lower == "false") {
    return RetroJsMode::kOff;
  }
  if (lower.empty() || lower == "lite" || lower == "on" || lower == "1" || lower == "true" ||
      lower == "proxy") {
    return RetroJsMode::kLite;
  }
  if (lower == "hardware" || lower == "hw" || lower == "c64" || lower == "cart") {
    return RetroJsMode::kHardware;
  }
  if (valid) *valid = false;
  return RetroJsMode::kLite;
}

const char *retro_js_mode_label(RetroJsMode mode) {
  switch (mode) {
    case RetroJsMode::kOff: return "Off";
    case RetroJsMode::kLite: return "Lite";
    case RetroJsMode::kHardware: return "Hardware";
  }
  return "Lite";
}

const char *retro_js_mode_cfg_value(RetroJsMode mode) {
  switch (mode) {
    case RetroJsMode::kOff: return "off";
    case RetroJsMode::kLite: return "lite";
    case RetroJsMode::kHardware: return "hardware";
  }
  return "lite";
}

int parse_retro_image_width(std::string_view token, bool *valid) {
  const std::string lower = to_lower_ascii(trim_ascii(token));
  if (valid) *valid = true;
  if (lower.empty() || lower == "auto" || lower == "0") return 0;
  if (lower == "20") return 20;
  if (lower == "32") return 32;
  if (lower == "38") return 38;
  if (lower == "76") return 76;
  if (valid) *valid = false;
  return 0;
}

std::string retro_image_width_label(int width_cols) {
  switch (width_cols) {
    case 20: return "20";
    case 32: return "32";
    case 38: return "38";
    case 76: return "76";
    default: return "Auto";
  }
}

std::string normalize_retro_home_url(std::string_view raw,
                                     bool restrict_to_c64ermu_only,
                                     bool *valid) {
  if (valid) *valid = true;
  const std::string trimmed = trim_ascii(raw);
  const std::string lower = to_lower_ascii(trimmed);
  if (trimmed.empty() || lower == "none" || lower == "off" ||
      lower == "disabled" || lower == "0") {
    return {};
  }
  if (contains_ctl_or_crlf(trimmed) ||
      trimmed.find(' ') != std::string::npos ||
      trimmed.find('\t') != std::string::npos) {
    if (valid) *valid = false;
    return {};
  }

  std::string candidate = trimmed;
  const std::size_t scheme_sep = candidate.find("://");
  if (scheme_sep != std::string::npos) {
    const std::string scheme = to_lower_ascii(candidate.substr(0, scheme_sep));
    if (scheme == "https" || scheme == "http") {
      // Unmodified Contiki WEBBROWSER speaks HTTP on port 80; RetroNetProxy
      // transparently upgrades to verified HTTPS.
      candidate = "http://" + candidate.substr(scheme_sep + 3);
    } else {
      if (valid) *valid = false;
      return {};
    }
  } else {
    if (candidate.find(':') != std::string::npos &&
        candidate.find('/') == std::string::npos &&
        candidate.find('.') == std::string::npos) {
      if (valid) *valid = false;
      return {};
    }
    candidate = "http://" + candidate;
  }

  const std::size_t host_start = 7; // after "http://"
  const std::size_t slash = candidate.find('/', host_start);
  std::string host = to_lower_ascii(
      slash == std::string::npos ? candidate.substr(host_start)
                                 : candidate.substr(host_start, slash - host_start));
  std::string path =
      slash == std::string::npos ? "/" : candidate.substr(slash);

  std::string host_only = host;
  const std::size_t colon = host_only.rfind(':');
  if (colon != std::string::npos && host_only.find(']') == std::string::npos) {
    host_only = host_only.substr(0, colon);
  }
  if (host_only.empty() || host_only.find('@') != std::string::npos ||
      host_only.find('\\') != std::string::npos) {
    if (valid) *valid = false;
    return {};
  }

  const bool apple_lock =
      restrict_to_c64ermu_only || RetroNetProxy::kAppleStoreRestrictedWeb;
  if (apple_lock && !RetroNetProxy::is_c64ermu_allowed_host(host_only)) {
    return "http://c64ermu.com/";
  }

  std::string normalized = "http://" + host + path;
  if (normalized.size() > 78u) {
    if (valid) *valid = false;
    return {};
  }
  return normalized;
}

// ===========================================================================
// RetroNetProxy lifecycle & config
// ===========================================================================

RetroNetProxy::RetroNetProxy()
    : active_fetches_(std::make_shared<std::atomic<std::size_t>>(0)) {}

RetroNetProxy::~RetroNetProxy() {
  clear_sessions();
}

void RetroNetProxy::set_config(const RetroProxyConfig &config) {
  std::lock_guard<std::mutex> lock(mutex_);
  config_ = config;
  if (config_.image_width_cols != 0 && config_.image_width_cols != 20 &&
      config_.image_width_cols != 32 && config_.image_width_cols != 38 &&
      config_.image_width_cols != 76) {
    config_.image_width_cols = 0;
  }
#if C64ERMU_APPLE_STORE_RESTRICTED_WEB
  // Compile-time Apple App Store invariant: never unlock arbitrary browsing.
  config_.restrict_to_c64ermu_only = true;
#endif
}

RetroProxyConfig RetroNetProxy::config() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return config_;
}

int RetroNetProxy::effective_image_width_cols() const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (config_.image_width_cols > 0) {
    return config_.image_width_cols;
  }
  return config_.machine_80_col ? 76 : 38;
}

void RetroNetProxy::set_fetcher(FetchFn fn) {
  std::lock_guard<std::mutex> lock(mutex_);
  custom_fetcher_ = std::move(fn);
}

void RetroNetProxy::reset_fetcher() {
  std::lock_guard<std::mutex> lock(mutex_);
  custom_fetcher_ = nullptr;
}

void RetroNetProxy::clear_sessions() {
  std::lock_guard<std::mutex> lock(mutex_);
  token_order_.clear();
  token_map_.clear();
  js_token_order_.clear();
  js_token_map_.clear();
}

std::size_t RetroNetProxy::active_fetch_count() const {
  return active_fetches_ ? active_fetches_->load(std::memory_order_relaxed) : 0u;
}

// ===========================================================================
// Host allowlist, URL & request validation
// ===========================================================================

bool RetroNetProxy::is_c64ermu_allowed_host(std::string_view host) {
  const std::string lower = to_lower_ascii(trim_ascii(host));
  return lower == "c64ermu.com" || lower == "www.c64ermu.com" ||
         lower == "c64ermu.online";
}

bool RetroNetProxy::parse_guest_http_request(std::string_view raw,
                                              GuestHttpRequest *out,
                                              std::string *error) {
  if (!out || raw.empty() || raw.size() > kMaxRequestBytes) {
    if (error) *error = "HTTP request empty or exceeds size limit";
    return false;
  }
  const std::size_t line_end = raw.find("\r\n");
  if (line_end == std::string_view::npos) {
    if (error) *error = "Malformed HTTP request line";
    return false;
  }
  const std::string_view req_line = raw.substr(0, line_end);
  if (contains_ctl_or_crlf(req_line)) {
    if (error) *error = "Control characters in request line";
    return false;
  }
  const std::size_t sp1 = req_line.find(' ');
  const std::size_t sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1) : std::string_view::npos;
  if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
    if (error) *error = "Incomplete HTTP request line";
    return false;
  }
  const std::string method(req_line.substr(0, sp1));
  if (method != "GET" && method != "HEAD") {
    if (error) *error = "Only GET and HEAD methods are permitted";
    return false;
  }
  std::string target(req_line.substr(sp1 + 1, sp2 - sp1 - 1));
  if (target.empty() || target.size() > 2048 || contains_ctl_or_crlf(target)) {
    if (error) *error = "Invalid request target";
    return false;
  }

  std::string host;
  uint16_t host_port = 80;
  std::string user_agent = "Contiki/3.x (; http://www.contiki-os.org/)";

  // Support absolute-URI form (e.g. GET http://c64ermu.com/ HTTP/1.0)
  const std::string target_lower = to_lower_ascii(target);
  if (target_lower.rfind("http://", 0) == 0) {
    const std::string_view rest = std::string_view(target).substr(7);
    const std::size_t slash = rest.find('/');
    host = to_lower_ascii(slash == std::string_view::npos ? rest : rest.substr(0, slash));
    target = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
  } else if (target[0] != '/') {
    if (error) *error = "Request target must start with '/'";
    return false;
  }

  std::size_t pos = line_end + 2;
  while (pos < raw.size()) {
    const std::size_t next = raw.find("\r\n", pos);
    if (next == std::string_view::npos || next == pos) {
      break;
    }
    const std::string_view line = raw.substr(pos, next - pos);
    pos = next + 2;
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos) continue;
    const std::string key = to_lower_ascii(trim_ascii(line.substr(0, colon)));
    const std::string val = trim_ascii(line.substr(colon + 1));
    if (contains_ctl_or_crlf(val)) {
      if (error) *error = "Header contains illegal control characters";
      return false;
    }
    if (key == "host" && !val.empty()) {
      host = to_lower_ascii(val);
    } else if (key == "user-agent" && !val.empty() && val.size() <= 200) {
      user_agent = val;
    } else if (key == "accept" && !val.empty() && val.size() <= 256) {
      out->accept = val;
    } else if (key == "cookie" && !val.empty() &&
               val.size() <= kMaxCookieHeaderBytes) {
      out->cookie = val;
    } else if (key == "x-bs-ua" && !val.empty() && val.size() <= 32) {
      out->x_bs_ua = to_lower_ascii(val);
    } else if (key == "x-bs-hw" && !val.empty() && val.size() <= 64) {
      out->x_bs_hw = to_lower_ascii(val);
    }
  }

  if (host.empty()) {
    if (error) *error = "Missing Host header";
    return false;
  }
  if (host.find('@') != std::string::npos || host.find('/') != std::string::npos ||
      host.find(' ') != std::string::npos || host.find('\\') != std::string::npos) {
    if (error) *error = "Illegal characters in Host header";
    return false;
  }
  // Parse optional :port on Host header (non-IPv6 bracketed)
  if (host[0] != '[') {
    const std::size_t colon = host.rfind(':');
    if (colon != std::string::npos) {
      const std::string port_s = host.substr(colon + 1);
      host = host.substr(0, colon);
      if (port_s.empty() || port_s.size() > 5) {
        if (error) *error = "Invalid Host port";
        return false;
      }
      unsigned long p = 0;
      for (char ch : port_s) {
        if (ch < '0' || ch > '9') {
          if (error) *error = "Non-numeric Host port";
          return false;
        }
        p = p * 10 + static_cast<unsigned long>(ch - '0');
      }
      if (p == 0 || p > 65535) {
        if (error) *error = "Out-of-range Host port";
        return false;
      }
      host_port = static_cast<uint16_t>(p);
    }
  }

  out->method = method;
  out->target = target;
  out->host = host;
  out->host_port = host_port;
  out->user_agent = user_agent;
  return true;
}

bool RetroNetProxy::validate_target_url(std::string_view url,
                                         const DestinationPolicy &policy,
                                         bool restrict_c64ermu_only,
                                         ParsedProxyUrl *out,
                                         std::string *reason) {
  if (url.empty() || url.size() > 2048 || contains_ctl_or_crlf(url)) {
    if (reason) *reason = "Malformed or oversized URL";
    return false;
  }
  const std::size_t sep = url.find("://");
  if (sep == std::string_view::npos) {
    if (reason) *reason = "Missing URL scheme";
    return false;
  }
  const std::string scheme = to_lower_ascii(url.substr(0, sep));
  if (scheme != "http" && scheme != "https") {
    if (reason) *reason = "Only http:// and https:// URLs are permitted";
    return false;
  }
  const std::string_view rest = url.substr(sep + 3);
  const std::size_t slash = rest.find_first_of("/?#");
  const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  std::string path = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
  if (!path.empty() && path[0] != '/') {
    path.insert(path.begin(), '/');
  }
  // Strip fragment (#...)
  const std::size_t hash = path.find('#');
  if (hash != std::string::npos) {
    path.resize(hash);
  }
  if (authority.empty()) {
    if (reason) *reason = "Empty URL authority";
    return false;
  }
  // Reject userinfo (user:pass@host) completely to block parser-confusion SSRF
  if (authority.find('@') != std::string_view::npos ||
      authority.find('\\') != std::string_view::npos ||
      authority.find(' ') != std::string_view::npos) {
    if (reason) *reason = "URL userinfo or illegal authority characters rejected";
    return false;
  }

  std::string host;
  uint16_t port = (scheme == "https") ? 443 : 80;
  if (authority[0] == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      if (reason) *reason = "Malformed IPv6 bracket authority";
      return false;
    }
    host = to_lower_ascii(authority.substr(1, close - 1));
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') {
        if (reason) *reason = "Invalid IPv6 authority suffix";
        return false;
      }
      const std::string port_s(authority.substr(close + 2));
      unsigned long p = std::strtoul(port_s.c_str(), nullptr, 10);
      if (p == 0 || p > 65535) {
        if (reason) *reason = "Invalid port";
        return false;
      }
      port = static_cast<uint16_t>(p);
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      host = to_lower_ascii(authority.substr(0, colon));
      const std::string port_s(authority.substr(colon + 1));
      if (port_s.empty() || port_s.size() > 5) {
        if (reason) *reason = "Invalid port";
        return false;
      }
      unsigned long p = 0;
      for (char ch : port_s) {
        if (ch < '0' || ch > '9') {
          if (reason) *reason = "Invalid port";
          return false;
        }
        p = p * 10 + static_cast<unsigned long>(ch - '0');
      }
      if (p == 0 || p > 65535) {
        if (reason) *reason = "Invalid port";
        return false;
      }
      port = static_cast<uint16_t>(p);
    } else {
      host = to_lower_ascii(authority);
    }
  }

  if (host.empty()) {
    if (reason) *reason = "Empty hostname";
    return false;
  }
  // Only standard web ports allowed by policy
  if (!policy.tcp_allowed(port) || (port != 80 && port != 443)) {
    if (reason) *reason = "Destination port blocked by policy (only 80/443 allowed)";
    return false;
  }

#if C64ERMU_APPLE_STORE_RESTRICTED_WEB
  restrict_c64ermu_only = true;
#endif
  if (restrict_c64ermu_only && !is_c64ermu_allowed_host(host)) {
    if (reason) {
      *reason = "Apple App Store build is restricted to c64ermu.com (4+ Age Rating)";
    }
    return false;
  }

  // Block explicit localhost / .local names immediately
  if (host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local")) {
    if (reason) *reason = "Local hostnames are blocked by destination policy";
    return false;
  }

  // Check IP literals immediately against DestinationPolicy
  if (const auto v4 = Ipv4Address::parse(host)) {
    if (!policy.address_allows(*v4)) {
      if (reason) *reason = "IPv4 destination blocked by destination policy";
      return false;
    }
  } else if (const auto v6 = Ipv6Address::parse(host)) {
    if (!policy.address_allows(*v6)) {
      if (reason) *reason = "IPv6 destination blocked by destination policy";
      return false;
    }
  }

  if (out) {
    out->scheme = scheme;
    out->host = host;
    out->port = port;
    out->path = path;
  }
  return true;
}

std::string RetroNetProxy::resolve_relative_url(const ParsedProxyUrl &base_url,
                                                 std::string_view href_raw) {
  const std::string href = trim_ascii(href_raw);
  if (href.empty() || href[0] == '#') {
    return {};
  }
  const std::string lower = to_lower_ascii(href);
  if (lower.rfind("javascript:", 0) == 0 || lower.rfind("data:", 0) == 0 ||
      lower.rfind("mailto:", 0) == 0 || lower.rfind("file:", 0) == 0 ||
      lower.rfind("vbscript:", 0) == 0 || lower.rfind("tel:", 0) == 0) {
    return {};
  }
  if (lower.rfind("http://", 0) == 0 || lower.rfind("https://", 0) == 0) {
    return href;
  }
  if (href.rfind("//", 0) == 0) {
    return base_url.scheme + ":" + href;
  }
  std::string origin = base_url.scheme + "://" + base_url.host;
  if ((base_url.scheme == "http" && base_url.port != 80) ||
      (base_url.scheme == "https" && base_url.port != 443)) {
    origin += ":" + std::to_string(base_url.port);
  }
  if (href[0] == '/') {
    return origin + href;
  }
  std::string dir = base_url.path;
  const std::size_t q = dir.find('?');
  if (q != std::string::npos) dir.resize(q);
  const std::size_t last_slash = dir.rfind('/');
  if (last_slash == std::string::npos) {
    dir = "/";
  } else {
    dir.resize(last_slash + 1);
  }
  return origin + dir + href;
}

std::optional<std::string> RetroNetProxy::detect_tty_alternate_url(
    std::string_view html, const ParsedProxyUrl &base_url) {
  const std::string lower = to_lower_ascii(html);
  std::size_t pos = 0;
  // Scan only the first 16 KiB (<head> region)
  const std::size_t limit = std::min<std::size_t>(html.size(), 16384);
  while (pos < limit) {
    const std::size_t lt = lower.find("<link", pos);
    if (lt == std::string::npos || lt >= limit) break;
    const std::size_t gt = html.find('>', lt + 5);
    if (gt == std::string_view::npos) break;
    pos = gt + 1;
    const std::string_view attrs = html.substr(lt + 5, gt - (lt + 5));
    const std::string rel = to_lower_ascii(trim_ascii(extract_attr(attrs, "rel")));
    const std::string media = to_lower_ascii(trim_ascii(extract_attr(attrs, "media")));
    if (rel == "alternate" && media == "tty") {
      const std::string href = extract_attr(attrs, "href");
      const std::string resolved = resolve_relative_url(base_url, href);
      if (resolved.empty()) continue;
      // Strictly require same-origin to prevent third-party alternate hijack
      ParsedProxyUrl alt_parsed;
      DestinationPolicy dummy_policy = DestinationPolicy::default_policy();
      if (validate_target_url(resolved, dummy_policy, false, &alt_parsed, nullptr) &&
          alt_parsed.host == base_url.host && alt_parsed.path != base_url.path) {
        return resolved;
      }
    }
  }
  return std::nullopt;
}

// ===========================================================================
// Image decode + ASCII / PETSCII rendering
// ===========================================================================

bool RetroNetProxy::decode_image_to_rgba(const uint8_t *data, std::size_t size,
                                          std::string_view content_type,
                                          DecodedRetroImage *out,
                                          std::string *error) {
  if (!data || size == 0 || !out || size > kMaxImageFetchBytes) {
    if (error) *error = "Empty or oversized image buffer";
    return false;
  }

  // Strictly reject AVIF / HEIC / JPEG XL fail-closed (excluded by policy)
  const std::string ct_lower = to_lower_ascii(content_type);
  if (ct_lower.find("avif") != std::string::npos ||
      ct_lower.find("heic") != std::string::npos ||
      ct_lower.find("heif") != std::string::npos ||
      ct_lower.find("jxl") != std::string::npos) {
    if (error) *error = "AVIF/HEIC/JPEG XL formats are excluded by security policy";
    return false;
  }
  if (size >= 12 && std::memcmp(data + 4, "ftyp", 4) == 0) {
    const std::string_view brand(reinterpret_cast<const char *>(data + 8), 4);
    if (brand == "avif" || brand == "avis" || brand == "heic" || brand == "heix" ||
        brand == "mif1" || brand == "msf1") {
      if (error) *error = "AVIF/HEIC formats are excluded by security policy";
      return false;
    }
  }
  if ((size >= 2 && data[0] == 0xFF && data[1] == 0x0A) ||
      (size >= 12 && std::memcmp(data, "\x00\x00\x00\x0CJXL ", 8) == 0)) {
    if (error) *error = "JPEG XL format is excluded by security policy";
    return false;
  }

  // 1. WebP via libwebpdecoder (BSD 3-Clause), dimension-checked BEFORE decode
  if (size >= 12 && std::memcmp(data, "RIFF", 4) == 0 &&
      std::memcmp(data + 8, "WEBP", 4) == 0) {
#if defined(C64ERMU_HAS_LIBWEBP) && C64ERMU_HAS_LIBWEBP
    int w = 0, h = 0;
    if (!WebPGetInfo(data, size, &w, &h) || w <= 0 || h <= 0) {
      if (error) *error = "Invalid WebP header";
      return false;
    }
    if (!check_image_dims(static_cast<uint32_t>(w), static_cast<uint32_t>(h), error)) {
      return false;
    }
    const std::size_t stride = static_cast<std::size_t>(w) * 4u;
    const std::size_t buf_bytes = stride * static_cast<std::size_t>(h);
    out->width = w;
    out->height = h;
    out->rgba.resize(buf_bytes);
    if (!WebPDecodeRGBAInto(data, size, out->rgba.data(), buf_bytes,
                            static_cast<int>(stride))) {
      out->rgba.clear();
      if (error) *error = "WebP decode failed";
      return false;
    }
    return true;
#else
    if (error) *error = "WebP decoder unavailable in this build";
    return false;
#endif
  }

  // 2. SVG (NanoSVG Zlib + clean-room fallback; ALWAYS reject DOCTYPE/ENTITY XXE!)
  const std::string_view head(reinterpret_cast<const char *>(data), std::min<std::size_t>(size, 512));
  const std::string head_lower = to_lower_ascii(head);
  if (ct_lower.find("svg") != std::string::npos ||
      head_lower.find("<svg") != std::string::npos ||
      head_lower.find("<!doctype") != std::string::npos ||
      head_lower.find("<!entity") != std::string::npos) {
    if (size > kMaxSvgBytes) {
      if (error) *error = "SVG exceeds 256 KiB cap";
      return false;
    }
    const std::string full_lower = to_lower_ascii(std::string_view(reinterpret_cast<const char *>(data), size));
    if (full_lower.find("<!doctype") != std::string::npos ||
        full_lower.find("<!entity") != std::string::npos) {
      if (error) *error = "SVG DOCTYPE/ENTITY rejected for security";
      return false;
    }
#if defined(C64ERMU_HAS_NANOSVG) && C64ERMU_HAS_NANOSVG
    std::string svg_copy(reinterpret_cast<const char *>(data), size);
    NSVGimage *svg_img = nsvgParse(svg_copy.data(), "px", 96.0f);
    if (svg_img && svg_img->width > 0.0f && svg_img->height > 0.0f) {
      const float max_dim = 160.0f;
      const float scale = std::min(1.0f, max_dim / std::max(svg_img->width, svg_img->height));
      const int rw = std::clamp(static_cast<int>(std::lround(svg_img->width * scale)), 8, 256);
      const int rh = std::clamp(static_cast<int>(std::lround(svg_img->height * scale)), 8, 256);
      NSVGrasterizer *rast = nsvgCreateRasterizer();
      if (rast) {
        out->width = rw;
        out->height = rh;
        out->rgba.assign(static_cast<std::size_t>(rw) * rh * 4u, 0u);
        nsvgRasterize(rast, svg_img, 0.0f, 0.0f, scale, out->rgba.data(), rw, rh, rw * 4);
        // Composite onto white background so dark strokes stay legible
        for (std::size_t i = 0; i < out->rgba.size(); i += 4) {
          const float a = out->rgba[i + 3] / 255.0f;
          out->rgba[i + 0] = static_cast<uint8_t>(out->rgba[i + 0] * a + 255.0f * (1.0f - a));
          out->rgba[i + 1] = static_cast<uint8_t>(out->rgba[i + 1] * a + 255.0f * (1.0f - a));
          out->rgba[i + 2] = static_cast<uint8_t>(out->rgba[i + 2] * a + 255.0f * (1.0f - a));
          out->rgba[i + 3] = 255u;
        }
        nsvgDeleteRasterizer(rast);
        nsvgDelete(svg_img);
        return true;
      }
      nsvgDelete(svg_img);
    } else if (svg_img) {
      nsvgDelete(svg_img);
    }
#endif
    return decode_svg_rgba(data, size, out, error);
  }

  // 3. Raster formats (PNG, Baseline + Progressive JPEG, GIF, BMP, TGA, PNM):
  //    Try stb_image (MIT/PD) with mandatory stbi_info_from_memory pre-check FIRST,
  //    falling back to our clean-room decoders.
#if defined(C64ERMU_HAS_STB_IMAGE) && C64ERMU_HAS_STB_IMAGE
  if (size <= static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    int iw = 0, ih = 0, icomp = 0;
    if (stbi_info_from_memory(data, static_cast<int>(size), &iw, &ih, &icomp) != 0) {
      if (iw <= 0 || ih <= 0 ||
          !check_image_dims(static_cast<uint32_t>(iw), static_cast<uint32_t>(ih), error)) {
        return false;
      }
      int dw = 0, dh = 0, dcomp = 0;
      unsigned char *pixels = stbi_load_from_memory(
          data, static_cast<int>(size), &dw, &dh, &dcomp, 4);
      if (pixels != nullptr) {
        if (dw > 0 && dh > 0 &&
            check_image_dims(static_cast<uint32_t>(dw), static_cast<uint32_t>(dh), error)) {
          out->width = dw;
          out->height = dh;
          out->rgba.assign(pixels, pixels + static_cast<std::size_t>(dw) * dh * 4u);
          stbi_image_free(pixels);
          return true;
        }
        stbi_image_free(pixels);
        return false;
      }
    }
  }
#endif

  // Clean-room built-in fallbacks (PNG / BMP / GIF / Baseline JPEG)
  if (size >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G') {
    png::Image img;
    if (!png::decode_rgba(data, size, &img, error)) {
      return false;
    }
    if (!check_image_dims(static_cast<uint32_t>(img.width),
                          static_cast<uint32_t>(img.height), error)) {
      return false;
    }
    out->width = img.width;
    out->height = img.height;
    out->rgba = std::move(img.rgba);
    return true;
  }
  if (size >= 2 && data[0] == 'B' && data[1] == 'M') {
    return decode_bmp_rgba(data, size, out, error);
  }
  if (size >= 6 && std::memcmp(data, "GIF8", 4) == 0) {
    return decode_gif_rgba(data, size, out, error);
  }
  if (size >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
    return decode_jpeg_rgba(data, size, out, error);
  }
  if (error) *error = "Unsupported image format";
  return false;
}

std::string RetroNetProxy::render_image_to_retro_html(
    const DecodedRetroImage &image, RetroImageMode mode, int width_cols,
    const std::string &alt_text, const std::string &back_url) {
  const int cols = std::clamp(width_cols, 16, 76);
  // C64 character cells are 8x8 square; cap rows so it fits Contiki cleanly
  const int max_rows = (cols > 40) ? 24 : 20;
  int rows = 1;
  if (image.width > 0 && image.height > 0) {
    rows = static_cast<int>(std::lround(
        static_cast<double>(image.height) * static_cast<double>(cols) /
        static_cast<double>(image.width)));
  }
  rows = std::clamp(rows, 2, max_rows);

  // Downsample with area averaging & composite alpha onto dark/white background
  std::vector<double> lum(static_cast<std::size_t>(cols) * rows, 255.0);
  for (int ry = 0; ry < rows; ++ry) {
    const int sy0 = (ry * image.height) / rows;
    const int sy1 = std::max(sy0 + 1, ((ry + 1) * image.height) / rows);
    for (int rx = 0; rx < cols; ++rx) {
      const int sx0 = (rx * image.width) / cols;
      const int sx1 = std::max(sx0 + 1, ((rx + 1) * image.width) / cols);
      double sum = 0.0;
      int cnt = 0;
      for (int y = sy0; y < sy1 && y < image.height; ++y) {
        for (int x = sx0; x < sx1 && x < image.width; ++x) {
          const std::size_t off = (static_cast<std::size_t>(y) * image.width + x) * 4u;
          const double a = image.rgba[off + 3] / 255.0;
          const double r = image.rgba[off + 0] * a + 255.0 * (1.0 - a);
          const double g = image.rgba[off + 1] * a + 255.0 * (1.0 - a);
          const double b = image.rgba[off + 2] * a + 255.0 * (1.0 - a);
          sum += 0.299 * r + 0.587 * g + 0.114 * b;
          ++cnt;
        }
      }
      lum[static_cast<std::size_t>(ry) * cols + rx] = (cnt > 0) ? (sum / cnt) : 255.0;
    }
  }

  // Zero-space ramps so unmodified Contiki htmlparser.c iswhitespace() NEVER
  // collapses adjacent columns!
  // ASCII ramp: dark -> light (10 levels)
  static constexpr char kAsciiRamp[] = "@%#*+=-:,.";
  static constexpr int kAsciiLevels = 10;
  // PETSCII ramp: dark -> light using Contiki-safe C64 block/stipple/shade glyphs
  // (all >= 0x21 and verified non-whitespace; high PETSCII 0xA6=checkerboard,
  // 0xBF=quadrant, 0xBE=diagonal, 0xA8=half-block, 0xB1=tee, plus dense ASCII)
  static constexpr uint8_t kPetsciiRamp[] = {
      0xA6, 0xBF, 0xA8, 0xBE, '#', '+', '=', ':', ',', '.'};
  static constexpr int kPetsciiLevels = 10;

  const int levels = (mode == RetroImageMode::kPetscii) ? kPetsciiLevels : kAsciiLevels;

  std::string body;
  body.reserve(static_cast<std::size_t>(cols + 8) * rows + 256);
  body += "<html><head><title>IMG: ";
  body += escape_html_ascii(alt_text.empty() ? "Image" : alt_text);
  body += "</title></head><body>";
  if (!back_url.empty()) {
    body += "<a href=\"";
    body += escape_html_ascii(back_url);
    body += "\">[Back]</a> ";
  }
  body += escape_html_ascii(alt_text.empty() ? "Image" : alt_text);
  body += " (";
  body += std::to_string(image.width);
  body += "x";
  body += std::to_string(image.height);
  body += " ";
  body += retro_image_mode_label(mode);
  body += ")<br>";

  // Floyd-Steinberg error diffusion across luminance grid
  for (int y = 0; y < rows; ++y) {
    for (int x = 0; x < cols; ++x) {
      const double old_v = std::clamp(lum[static_cast<std::size_t>(y) * cols + x], 0.0, 255.0);
      const int idx = std::clamp(
          static_cast<int>(std::lround((old_v / 255.0) * (levels - 1))),
          0, levels - 1);
      const double new_v = (static_cast<double>(idx) / (levels - 1)) * 255.0;
      const double err = old_v - new_v;
      if (x + 1 < cols) lum[static_cast<std::size_t>(y) * cols + (x + 1)] += err * (7.0 / 16.0);
      if (y + 1 < rows) {
        if (x > 0) lum[static_cast<std::size_t>(y + 1) * cols + (x - 1)] += err * (3.0 / 16.0);
        lum[static_cast<std::size_t>(y + 1) * cols + x] += err * (5.0 / 16.0);
        if (x + 1 < cols) lum[static_cast<std::size_t>(y + 1) * cols + (x + 1)] += err * (1.0 / 16.0);
      }
      if (mode == RetroImageMode::kPetscii) {
        body.push_back(static_cast<char>(kPetsciiRamp[idx]));
      } else {
        body.push_back(kAsciiRamp[idx]);
      }
    }
    body += "<br>";
  }
  body += "</body></html>";
  return body;
}

// ===========================================================================
// Opaque session image token cache (prevents open-proxy SSRF)
// ===========================================================================

std::string RetroNetProxy::register_image_token(const std::string &image_url,
                                                 const std::string &alt_text,
                                                 const std::string &back_url) {
  std::lock_guard<std::mutex> lock(mutex_);
  // Deduplicate if already present
  for (const auto &kv : token_map_) {
    if (kv.second.image_url == image_url) {
      return kv.first;
    }
  }
  if (token_order_.size() >= kMaxImageTokens) {
    const std::string oldest = token_order_.front();
    token_order_.pop_front();
    token_map_.erase(oldest);
  }
  // Generate deterministic opaque 16-hex token (FNV-1a mix + counter)
  uint64_t h = 14695981039346656037ull ^ (next_token_seq_++ * 1099511628211ull);
  for (unsigned char c : image_url) {
    h ^= c;
    h *= 1099511628211ull;
  }
  char hex[17];
  std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(h));
  std::string token(hex);
  token_order_.push_back(token);
  token_map_[token] = ImageTokenEntry{token, image_url, alt_text, back_url};
  return token;
}

std::optional<RetroNetProxy::ImageTokenEntry> RetroNetProxy::lookup_image_token(
    std::string_view token) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = token_map_.find(std::string(token));
  if (it == token_map_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::string RetroNetProxy::register_js_token(JsTokenEntry entry) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (js_token_order_.size() >= kMaxJsTokens) {
    const std::string oldest = js_token_order_.front();
    js_token_order_.pop_front();
    js_token_map_.erase(oldest);
  }
  uint64_t h = 14695981039346656037ull ^ (next_token_seq_++ * 1099511628211ull);
  h ^= static_cast<uint64_t>(entry.handler_id + 31);
  h *= 1099511628211ull;
  for (unsigned char c : entry.base_url.path) {
    h ^= c;
    h *= 1099511628211ull;
  }
  char hex[17];
  std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(h));
  entry.token = hex;
  js_token_order_.push_back(entry.token);
  const std::string tok = entry.token;
  js_token_map_[tok] = std::move(entry);
  return tok;
}

std::optional<RetroNetProxy::JsTokenEntry> RetroNetProxy::lookup_js_token(
    std::string_view token) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = js_token_map_.find(std::string(token));
  if (it == js_token_map_.end()) {
    return std::nullopt;
  }
  return it->second;
}

// ===========================================================================
// Bounded Partial CSS Parser (<style> + inline style="...") for Contiki
// ===========================================================================

enum class CssTextTransform : uint8_t { kNone = 0, kUpper = 1, kLower = 2 };

struct CssStyleProps {
  bool hidden = false;
  bool unhide = false; // explicit display:block/inline/flex overrides prior display:none
  int heading_level = 0; // 0 = none, 3 = <h3>, 4 = <h4>
  bool bold = false;
  bool italic = false;
  bool underline = false;
  bool strike = false;
  bool block_break = false;
  bool list_item = false;
  CssTextTransform text_transform = CssTextTransform::kNone;
};

struct CssRule {
  std::string tag;        // optional lowercase tag
  std::string class_name; // optional lowercase class
  std::string id_name;    // optional lowercase id
  CssStyleProps props;
};

void parse_css_declarations(std::string_view decls, CssStyleProps *out) {
  std::size_t pos = 0;
  while (pos < decls.size()) {
    const std::size_t semi = decls.find(';', pos);
    const std::string_view item =
        (semi == std::string_view::npos) ? decls.substr(pos) : decls.substr(pos, semi - pos);
    pos = (semi == std::string_view::npos) ? decls.size() : semi + 1;
    const std::size_t colon = item.find(':');
    if (colon == std::string_view::npos) continue;
    const std::string prop = to_lower_ascii(trim_ascii(item.substr(0, colon)));
    std::string val = to_lower_ascii(trim_ascii(item.substr(colon + 1)));
    const std::size_t bang = val.find("!important");
    if (bang != std::string::npos) {
      val = trim_ascii(val.substr(0, bang));
    }
    if (val.empty()) continue;

    if (prop == "display") {
      if (val == "none") {
        out->hidden = true;
        out->unhide = false;
      } else if (val == "list-item") {
        out->list_item = true;
        out->hidden = false;
        out->unhide = true;
      } else if (val == "block" || val == "flex" || val == "grid" || val == "table" ||
                 val == "inline" || val == "inline-block" || val == "inline-flex") {
        out->hidden = false;
        out->unhide = true;
        if (val != "inline" && val != "inline-block" && val != "inline-flex") {
          out->block_break = true;
        }
      }
    } else if (prop == "visibility") {
      if (val == "hidden" || val == "collapse") {
        out->hidden = true;
        out->unhide = false;
      } else if (val == "visible") {
        out->hidden = false;
        out->unhide = true;
      }
    } else if (prop == "font-weight") {
      if (val == "bold" || val == "bolder") {
        out->bold = true;
      } else {
        const long w = std::strtol(val.c_str(), nullptr, 10);
        if (w >= 600) out->bold = true;
      }
    } else if (prop == "font-style") {
      if (val == "italic" || val == "oblique") {
        out->italic = true;
      }
    } else if (prop == "text-transform") {
      if (val == "uppercase") {
        out->text_transform = CssTextTransform::kUpper;
      } else if (val == "lowercase") {
        out->text_transform = CssTextTransform::kLower;
      }
    } else if (prop == "text-decoration" || prop == "text-decoration-line") {
      if (val.find("line-through") != std::string::npos) {
        out->strike = true;
      }
      if (val.find("underline") != std::string::npos) {
        out->underline = true;
      }
    } else if (prop == "font-size") {
      if (val == "xx-large" || val == "x-large") {
        out->heading_level = 3;
      } else if (val == "large") {
        out->heading_level = 4;
      } else {
        char *end = nullptr;
        const double num = std::strtod(val.c_str(), &end);
        if (end != val.c_str() && std::isfinite(num) && num > 0.0) {
          const std::string unit = trim_ascii(end);
          if (unit == "px") {
            if (num >= 24.0) out->heading_level = 3;
            else if (num >= 18.0) out->heading_level = 4;
          } else if (unit == "pt") {
            if (num >= 18.0) out->heading_level = 3;
            else if (num >= 14.0) out->heading_level = 4;
          } else if (unit == "em" || unit == "rem") {
            if (num >= 1.5) out->heading_level = 3;
            else if (num >= 1.2) out->heading_level = 4;
          } else if (unit == "%") {
            if (num >= 150.0) out->heading_level = 3;
            else if (num >= 120.0) out->heading_level = 4;
          }
        }
      }
    }
  }
}

void merge_css_props(CssStyleProps *dst, const CssStyleProps &src) {
  if (src.hidden) {
    dst->hidden = true;
    dst->unhide = false;
  } else if (src.unhide) {
    dst->hidden = false;
    dst->unhide = true;
  }
  if (src.heading_level != 0) dst->heading_level = src.heading_level;
  if (src.bold) dst->bold = true;
  if (src.italic) dst->italic = true;
  if (src.underline) dst->underline = true;
  if (src.strike) dst->strike = true;
  if (src.block_break) dst->block_break = true;
  if (src.list_item) dst->list_item = true;
  if (src.text_transform != CssTextTransform::kNone) {
    dst->text_transform = src.text_transform;
  }
}

std::string strip_css_comments(std::string_view raw) {
  std::string out;
  const std::size_t capped = std::min<std::size_t>(raw.size(), RetroNetProxy::kMaxCssBytes);
  out.reserve(capped);
  std::size_t i = 0;
  while (i < capped) {
    if (i + 1 < capped && raw[i] == '/' && raw[i + 1] == '*') {
      const std::size_t end = raw.find("*/", i + 2);
      if (end == std::string_view::npos || end >= capped) {
        break;
      }
      i = end + 2;
      continue;
    }
    out.push_back(raw[i++]);
  }
  return out;
}

bool eval_media_query(std::string_view cond_raw, int viewport_width_px) {
  const std::string cond = to_lower_ascii(trim_ascii(cond_raw));
  if (cond.empty()) return true;
  if (cond.find("print") != std::string::npos &&
      cond.find("not print") == std::string::npos &&
      cond.find("screen") == std::string::npos) {
    return false;
  }
  auto parse_px_val = [&](std::size_t after_colon) -> int {
    while (after_colon < cond.size() &&
           std::isspace(static_cast<unsigned char>(cond[after_colon]))) {
      ++after_colon;
    }
    char *end = nullptr;
    const double v = std::strtod(cond.c_str() + after_colon, &end);
    if (end == cond.c_str() + after_colon || !std::isfinite(v) || v < 0.0) {
      return -1;
    }
    const std::string unit = trim_ascii(std::string_view(end, std::min<std::size_t>(4, std::strlen(end))));
    if (unit.rfind("em", 0) == 0 || unit.rfind("rem", 0) == 0) {
      return static_cast<int>(v * 16.0);
    }
    return static_cast<int>(v);
  };

  std::size_t p = 0;
  while ((p = cond.find("max-width", p)) != std::string::npos) {
    const std::size_t col = cond.find(':', p + 9);
    if (col != std::string::npos) {
      const int max_w = parse_px_val(col + 1);
      if (max_w >= 0 && viewport_width_px > max_w) return false;
    }
    p += 9;
  }
  p = 0;
  while ((p = cond.find("min-width", p)) != std::string::npos) {
    const std::size_t col = cond.find(':', p + 9);
    if (col != std::string::npos) {
      const int min_w = parse_px_val(col + 1);
      if (min_w >= 0 && viewport_width_px < min_w) return false;
    }
    p += 9;
  }
  return true;
}

void parse_stylesheet_rules(std::string_view css_raw, std::vector<CssRule> *rules,
                            int viewport_width_px = 390, int media_depth = 0) {
  if (!rules || rules->size() >= RetroNetProxy::kMaxCssRules || media_depth > 4) return;
  const std::string clean = strip_css_comments(css_raw);
  std::size_t pos = 0;
  while (pos < clean.size() && rules->size() < RetroNetProxy::kMaxCssRules) {
    while (pos < clean.size() && std::isspace(static_cast<unsigned char>(clean[pos]))) ++pos;
    if (pos >= clean.size()) break;

    if (clean[pos] == '@') {
      const std::size_t semi = clean.find(';', pos);
      const std::size_t brace = clean.find('{', pos);
      if (semi != std::string::npos && (brace == std::string::npos || semi < brace)) {
        pos = semi + 1;
        continue;
      }
      if (brace != std::string::npos) {
        const std::string at_hdr = to_lower_ascii(trim_ascii(
            std::string_view(clean.data() + pos, brace - pos)));
        const std::size_t body_start = brace + 1;
        int depth = 1;
        pos = body_start;
        while (pos < clean.size() && depth > 0) {
          if (clean[pos] == '{') ++depth;
          else if (clean[pos] == '}') --depth;
          ++pos;
        }
        const std::size_t body_end = (depth == 0 && pos > body_start) ? (pos - 1) : pos;
        if (at_hdr.rfind("@media", 0) == 0 && body_end > body_start) {
          const std::string_view cond(at_hdr.data() + 6, at_hdr.size() - 6);
          if (eval_media_query(cond, viewport_width_px)) {
            parse_stylesheet_rules(
                std::string_view(clean.data() + body_start, body_end - body_start),
                rules, viewport_width_px, media_depth + 1);
          }
        }
        continue;
      }
      break;
    }

    const std::size_t open = clean.find('{', pos);
    if (open == std::string::npos) break;
    const std::size_t close = clean.find('}', open + 1);
    if (close == std::string::npos) break;

    const std::string_view sel_list(clean.data() + pos, open - pos);
    const std::string_view decl_body(clean.data() + open + 1, close - open - 1);
    pos = close + 1;

    CssStyleProps props;
    parse_css_declarations(decl_body, &props);
    if (!props.hidden && !props.unhide && props.heading_level == 0 && !props.bold &&
        !props.italic && !props.underline && !props.strike && !props.block_break &&
        !props.list_item && props.text_transform == CssTextTransform::kNone) {
      continue;
    }

    std::size_t sp = 0;
    while (sp < sel_list.size() && rules->size() < RetroNetProxy::kMaxCssRules) {
      const std::size_t comma = sel_list.find(',', sp);
      const std::string sel = to_lower_ascii(trim_ascii(
          (comma == std::string_view::npos) ? sel_list.substr(sp) : sel_list.substr(sp, comma - sp)));
      sp = (comma == std::string_view::npos) ? sel_list.size() : comma + 1;
      if (sel.empty() || sel.find_first_of(" >+~:[]*") != std::string::npos) {
        continue;
      }
      CssRule r;
      r.props = props;
      if (sel[0] == '.') {
        r.class_name = sel.substr(1);
      } else if (sel[0] == '#') {
        r.id_name = sel.substr(1);
      } else {
        const std::size_t dot = sel.find('.');
        const std::size_t hash = sel.find('#');
        if (dot != std::string::npos) {
          r.tag = sel.substr(0, dot);
          r.class_name = sel.substr(dot + 1);
        } else if (hash != std::string::npos) {
          r.tag = sel.substr(0, hash);
          r.id_name = sel.substr(hash + 1);
        } else {
          r.tag = sel;
        }
      }
      if (!r.tag.empty() || !r.class_name.empty() || !r.id_name.empty()) {
        rules->push_back(std::move(r));
      }
    }
  }
}

bool css_rule_matches(const CssRule &rule, std::string_view tag,
                      std::string_view id_lower,
                      const std::vector<std::string> &classes_lower) {
  if (!rule.tag.empty() && rule.tag != tag) return false;
  if (!rule.id_name.empty() && rule.id_name != id_lower) return false;
  if (!rule.class_name.empty()) {
    if (std::find(classes_lower.begin(), classes_lower.end(), rule.class_name) ==
        classes_lower.end()) {
      return false;
    }
  }
  return true;
}

bool is_void_html_tag(std::string_view tag) {
  return tag == "br" || tag == "hr" || tag == "img" || tag == "input" ||
         tag == "meta" || tag == "link" || tag == "source" || tag == "area" ||
         tag == "base" || tag == "col" || tag == "wbr" || tag == "frame";
}

bool has_boolean_html_attr(std::string_view attrs, std::string_view name) {
  const std::string lower = to_lower_ascii(attrs);
  const std::string target = to_lower_ascii(name);
  std::size_t pos = 0;
  while ((pos = lower.find(target, pos)) != std::string::npos) {
    const bool left_ok = (pos == 0) || std::isspace(static_cast<unsigned char>(lower[pos - 1]));
    const std::size_t after = pos + target.size();
    const bool right_ok = (after >= lower.size()) ||
                          std::isspace(static_cast<unsigned char>(lower[after])) ||
                          lower[after] == '=' || lower[after] == '/';
    if (left_ok && right_ok) {
      if (after < lower.size() && lower[after] == '=') {
        const std::string val = to_lower_ascii(trim_ascii(extract_attr(attrs, name)));
        return val != "false" && val != "0";
      }
      return true;
    }
    pos = after;
  }
  return false;
}

std::string pick_smallest_srcset_url(std::string_view srcset) {
  std::string best_url;
  long best_w = std::numeric_limits<long>::max();
  std::size_t pos = 0;
  while (pos < srcset.size()) {
    const std::size_t comma = srcset.find(',', pos);
    const std::string entry = trim_ascii(
        (comma == std::string_view::npos) ? srcset.substr(pos) : srcset.substr(pos, comma - pos));
    pos = (comma == std::string_view::npos) ? srcset.size() : comma + 1;
    if (entry.empty()) continue;
    const std::size_t sp = entry.find_first_of(" \t\r\n");
    const std::string url = (sp == std::string::npos) ? entry : entry.substr(0, sp);
    if (url.empty()) continue;
    long w = 10000;
    if (sp != std::string::npos) {
      const std::string desc = to_lower_ascii(trim_ascii(entry.substr(sp + 1)));
      if (!desc.empty() && (desc.back() == 'w' || desc.back() == 'x')) {
        const long parsed = std::strtol(desc.c_str(), nullptr, 10);
        if (parsed > 0) {
          w = (desc.back() == 'x') ? (parsed * 320L) : parsed;
        }
      }
    }
    if (best_url.empty() || w < best_w) {
      best_w = w;
      best_url = url;
    }
  }
  return best_url;
}

std::string extract_onclick_nav_url(std::string_view onclick_raw) {
  const std::string s = trim_ascii(onclick_raw);
  if (s.empty() || s.size() > 512) return {};
  const std::string lower = to_lower_ascii(s);
  const std::size_t loc = lower.find("location");
  const std::size_t wopen = lower.find("window.open");
  std::size_t start = std::string::npos;
  if (loc != std::string::npos) {
    start = loc + 8;
  } else if (wopen != std::string::npos) {
    start = wopen + 11;
  } else {
    return {};
  }
  const std::size_t q1 = s.find_first_of("'\"", start);
  if (q1 == std::string::npos) return {};
  const char quote = s[q1];
  const std::size_t q2 = s.find(quote, q1 + 1);
  if (q2 == std::string::npos || q2 <= q1 + 1) return {};
  return trim_ascii(std::string_view(s).substr(q1 + 1, q2 - q1 - 1));
}

std::string decode_json_string_literal(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  for (std::size_t i = 0; i < raw.size() && out.size() < 240; ++i) {
    if (raw[i] == '\\' && i + 1 < raw.size()) {
      const char n = raw[++i];
      switch (n) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'n': case 'r': case 't': out.push_back(' '); break;
        case 'u':
          if (i + 4 < raw.size()) i += 4;
          break;
        default: out.push_back(n); break;
      }
    } else if (static_cast<unsigned char>(raw[i]) >= 0x20u &&
               static_cast<unsigned char>(raw[i]) < 0x7Fu) {
      out.push_back(raw[i]);
    }
  }
  return trim_ascii(out);
}

std::string extract_tier1_json_hydration(std::string_view ascii_html,
                                         const ParsedProxyUrl &base_url,
                                         const std::string &guest_host) {
  const std::string lower = to_lower_ascii(ascii_html);
  std::string out;
  std::size_t items = 0;
  std::size_t scan = 0;

  auto scan_json_blob = [&](std::string_view blob) {
    static constexpr std::string_view kTextKeys[] = {
        "\"headline\"", "\"title\"", "\"name\"", "\"description\"", "\"summary\""};
    static constexpr std::string_view kUrlKeys[] = {
        "\"url\"", "\"link\"", "\"href\""};
    const std::size_t lim = std::min<std::size_t>(blob.size(), 32768);
    std::size_t p = 0;
    while (p < lim && items < 16 && out.size() < 4096) {
      const std::size_t q = blob.find('"', p);
      if (q == std::string_view::npos || q >= lim) break;
      const std::size_t q_end = blob.find('"', q + 1);
      if (q_end == std::string_view::npos || q_end >= lim) break;
      const std::string_view key_tok = blob.substr(q, q_end - q + 1);
      p = q_end + 1;
      bool is_text = false;
      bool is_url = false;
      for (auto k : kTextKeys) {
        if (to_lower_ascii(key_tok) == k) { is_text = true; break; }
      }
      if (!is_text) {
        for (auto k : kUrlKeys) {
          if (to_lower_ascii(key_tok) == k) { is_url = true; break; }
        }
      }
      if (!is_text && !is_url) continue;

      std::size_t colon = p;
      while (colon < lim && std::isspace(static_cast<unsigned char>(blob[colon]))) ++colon;
      if (colon >= lim || blob[colon] != ':') continue;
      ++colon;
      while (colon < lim && std::isspace(static_cast<unsigned char>(blob[colon]))) ++colon;
      if (colon >= lim || blob[colon] != '"') continue;

      std::size_t val_start = colon + 1;
      std::size_t val_end = val_start;
      while (val_end < lim) {
        if (blob[val_end] == '\\' && val_end + 1 < lim) {
          val_end += 2;
          continue;
        }
        if (blob[val_end] == '"') break;
        ++val_end;
      }
      if (val_end >= lim) break;
      p = val_end + 1;

      const std::string val = decode_json_string_literal(blob.substr(val_start, val_end - val_start));
      if (val.empty()) continue;

      if (is_url) {
        std::string resolved = RetroNetProxy::resolve_relative_url(base_url, val);
        if (!resolved.empty()) {
          if (to_lower_ascii(resolved).rfind("https://", 0) == 0) {
            resolved = "http://" + resolved.substr(8);
          }
          out += "<br><a href=\"" + escape_html_ascii(resolved) + "\">" +
                 escape_html_ascii(resolved) + "</a>";
          ++items;
        }
      } else {
        out += "<p>" + escape_html_ascii(val) + "</p>";
        ++items;
      }
    }
  };

  while (scan < lower.size() && items < 16) {
    const std::size_t s_open = lower.find("<script", scan);
    if (s_open == std::string::npos) break;
    const std::size_t s_gt = lower.find('>', s_open + 7);
    if (s_gt == std::string::npos) break;
    const std::size_t s_close = lower.find("</script", s_gt + 1);
    if (s_close == std::string::npos) break;
    const std::string_view attrs = ascii_html.substr(s_open + 7, s_gt - (s_open + 7));
    const std::string type_l = to_lower_ascii(trim_ascii(extract_attr(attrs, "type")));
    const std::string id_l = to_lower_ascii(trim_ascii(extract_attr(attrs, "id")));
    if (type_l == "application/ld+json" || id_l == "__next_data__" || id_l == "__nuxt_data__") {
      scan_json_blob(ascii_html.substr(s_gt + 1, s_close - (s_gt + 1)));
    }
    scan = s_close + 9;
  }
  (void)guest_host;
  return out;
}

std::vector<std::string> extract_external_stylesheet_urls(
    std::string_view html, const ParsedProxyUrl &base_url) {
  std::vector<std::string> urls;
  const std::string lower = to_lower_ascii(html);
  const std::size_t limit = std::min<std::size_t>(html.size(), 32768);
  std::size_t pos = 0;
  while (pos < limit && urls.size() < RetroNetProxy::kMaxExternalStylesheets) {
    const std::size_t lt = lower.find("<link", pos);
    if (lt == std::string::npos || lt >= limit) break;
    const std::size_t gt = html.find('>', lt + 5);
    if (gt == std::string_view::npos) break;
    pos = gt + 1;
    const std::string_view attrs = html.substr(lt + 5, gt - (lt + 5));
    const std::string rel = to_lower_ascii(trim_ascii(extract_attr(attrs, "rel")));
    if (rel.find("stylesheet") == std::string::npos) continue;
    const std::string media = to_lower_ascii(trim_ascii(extract_attr(attrs, "media")));
    if (!media.empty() && media.find("print") != std::string::npos &&
        media.find("screen") == std::string::npos) {
      continue;
    }
    const std::string href = extract_attr(attrs, "href");
    const std::string resolved = RetroNetProxy::resolve_relative_url(base_url, href);
    if (!resolved.empty() &&
        std::find(urls.begin(), urls.end(), resolved) == urls.end()) {
      urls.push_back(resolved);
    }
  }
  return urls;
}

void resolve_upstream_ua_profile(const RetroProxyConfig &cfg,
                                 const GuestHttpRequest &guest_req,
                                 std::string *out_ua,
                                 bool *out_mobile_headers,
                                 int *out_viewport_px) {
  RetroUserAgentMode eff = cfg.user_agent_mode;
  if (!guest_req.x_bs_ua.empty()) {
    bool valid = false;
    const RetroUserAgentMode parsed = parse_retro_user_agent_mode(guest_req.x_bs_ua, &valid);
    if (valid) {
      eff = parsed;
    } else {
      eff = RetroUserAgentMode::kBreadSurf;
    }
  }
  switch (eff) {
    case RetroUserAgentMode::kMobile:
      *out_ua = "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
      *out_mobile_headers = true;
      *out_viewport_px = (cfg.mobile_viewport_px > 0) ? cfg.mobile_viewport_px : 390;
      break;
    case RetroUserAgentMode::kDesktop:
      *out_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
      *out_mobile_headers = false;
      *out_viewport_px = 1280;
      break;
    case RetroUserAgentMode::kBreadSurf:
    default:
      *out_ua = guest_req.user_agent;
      *out_mobile_headers = false;
      *out_viewport_px = 480;
      break;
  }
}

// ===========================================================================
// HTML Simplifier for unmodified Contiki WEBBROWSER & BreadSurf 64/128
// ===========================================================================

std::string RetroNetProxy::simplify_html(
    std::string_view html,
    const ParsedProxyUrl &base_url,
    const std::string &guest_host,
    bool preserve_rich_inline,
    std::string_view extra_css,
    int viewport_width_px,
    bool js_executed,
    bool preserve_hw_assets,
    const std::unordered_map<int, std::string> *js_handler_links) {
  const RetroProxyConfig cfg = config();
  const bool emu = cfg.emulate_unsupported_tags;
  const std::string ascii_html = transliterate_utf8_to_ascii(html);

  std::string title;
  std::string page_bgcolor;
  std::string body_out;
  body_out.reserve(std::min<std::size_t>(ascii_html.size(), kMaxOutputHtmlBytes));

  std::string page_back_url = "http://" + guest_host + base_url.path;

  std::vector<CssRule> css_rules;
  if (emu) {
    std::size_t css_budget = kMaxCssBytes;
    if (!extra_css.empty()) {
      const std::size_t ext_len = std::min<std::size_t>(extra_css.size(), css_budget);
      parse_stylesheet_rules(extra_css.substr(0, ext_len), &css_rules, viewport_width_px);
      css_budget -= ext_len;
    }
    const std::string lower_html = to_lower_ascii(ascii_html);
    std::size_t scan = 0;
    while (scan < lower_html.size() && css_budget > 0 &&
           css_rules.size() < kMaxCssRules) {
      const std::size_t s_open = lower_html.find("<style", scan);
      if (s_open == std::string::npos) break;
      const std::size_t s_gt = lower_html.find('>', s_open + 6);
      if (s_gt == std::string::npos) break;
      const std::size_t s_close = lower_html.find("</style", s_gt + 1);
      const std::size_t end_pos = (s_close == std::string::npos) ? ascii_html.size() : s_close;
      const std::size_t chunk_len = std::min<std::size_t>(end_pos - (s_gt + 1), css_budget);
      parse_stylesheet_rules(std::string_view(ascii_html).substr(s_gt + 1, chunk_len),
                             &css_rules, viewport_width_px);
      css_budget -= chunk_len;
      scan = (s_close == std::string::npos) ? ascii_html.size() : s_close + 8;
    }
  }
  auto sanitize_hw_id = [](std::string_view raw) -> std::string {
    const std::string t = trim_ascii(raw);
    if (t.empty() || t.size() > 15u) return {};
    for (char c : t) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-';
      if (!ok) return {};
    }
    return t;
  };
  auto sanitize_hw_payload = [](std::string_view raw, std::size_t max_len) -> std::string {
    std::string out;
    out.reserve(std::min(raw.size(), max_len));
    for (std::size_t i = 0; i < raw.size() && out.size() < max_len; ++i) {
      const unsigned char c = static_cast<unsigned char>(raw[i]);
      if (c == '<' && i + 1 < raw.size() && raw[i + 1] == '/') {
        // Prevent </script> or </style> breakout inside pass-through payload.
        if (out.size() + 3 <= max_len) {
          out += "<\\/";
        }
        ++i;
        continue;
      }
      if (c == '\n' || c == '\r' || c == '\t') {
        if (!out.empty() && out.back() != ' ') out.push_back(' ');
      } else if (c >= 0x20u && c <= 0x7Eu) {
        out.push_back(static_cast<char>(c));
      }
    }
    return trim_ascii(out);
  };

  std::string hw_pass_css;
  std::string hw_pass_js;
  if (preserve_hw_assets && emu) {
    constexpr std::size_t kMaxHwPassCssBytes = 1024;
    constexpr std::size_t kMaxHwPassJsBytes = 1536;
    const std::string lower_html = to_lower_ascii(ascii_html);
    if (!extra_css.empty()) {
      hw_pass_css = sanitize_hw_payload(extra_css, kMaxHwPassCssBytes);
    }
    std::size_t scan = 0;
    while (scan < lower_html.size() && hw_pass_css.size() < kMaxHwPassCssBytes) {
      const std::size_t o = lower_html.find("<style", scan);
      if (o == std::string::npos) break;
      const std::size_t gt = lower_html.find('>', o + 6);
      if (gt == std::string::npos) break;
      const std::size_t cl = lower_html.find("</style", gt + 1);
      const std::size_t ep = (cl == std::string::npos) ? ascii_html.size() : cl;
      const std::string piece = sanitize_hw_payload(
          std::string_view(ascii_html).substr(gt + 1, ep - (gt + 1)),
          kMaxHwPassCssBytes - hw_pass_css.size());
      if (!piece.empty()) {
        if (!hw_pass_css.empty() && hw_pass_css.size() < kMaxHwPassCssBytes) {
          hw_pass_css.push_back(' ');
        }
        hw_pass_css.append(piece, 0, kMaxHwPassCssBytes - hw_pass_css.size());
      }
      scan = (cl == std::string::npos) ? ascii_html.size() : cl + 8;
    }
    scan = 0;
    while (scan < lower_html.size() && hw_pass_js.size() < kMaxHwPassJsBytes) {
      const std::size_t o = lower_html.find("<script", scan);
      if (o == std::string::npos) break;
      const std::size_t gt = lower_html.find('>', o + 7);
      if (gt == std::string::npos) break;
      const std::size_t cl = lower_html.find("</script", gt + 1);
      const std::size_t ep = (cl == std::string::npos) ? ascii_html.size() : cl;
      const std::string_view open_attrs(ascii_html.data() + o + 7, gt - (o + 7));
      const std::string stype = to_lower_ascii(trim_ascii(extract_attr(open_attrs, "type")));
      const bool is_json_data =
          stype.find("json") != std::string::npos;
      const bool has_src = !trim_ascii(extract_attr(open_attrs, "src")).empty();
      if (!is_json_data && !has_src) {
        const std::string piece = sanitize_hw_payload(
            std::string_view(ascii_html).substr(gt + 1, ep - (gt + 1)),
            kMaxHwPassJsBytes - hw_pass_js.size());
        if (!piece.empty()) {
          if (!hw_pass_js.empty() && hw_pass_js.size() < kMaxHwPassJsBytes) {
            hw_pass_js.push_back(';');
          }
          hw_pass_js.append(piece, 0, kMaxHwPassJsBytes - hw_pass_js.size());
        }
      }
      scan = (cl == std::string::npos) ? ascii_html.size() : cl + 9;
    }
  }

  struct CssFrame {
    std::string tag;
    bool hid = false;
    int heading_level = 0;
    bool bold = false;
    bool italic = false;
    bool underline = false;
    bool strike = false;
    CssTextTransform text_transform = CssTextTransform::kNone;
  };
  std::vector<CssFrame> css_stack;
  int hidden_depth = 0;
  std::string pending_picture_src;
  std::string onclick_button_href;
  bool in_onclick_button = false;

  auto active_text_transform = [&]() -> CssTextTransform {
    for (auto it = css_stack.rbegin(); it != css_stack.rend(); ++it) {
      if (it->text_transform != CssTextTransform::kNone) {
        return it->text_transform;
      }
    }
    return CssTextTransform::kNone;
  };

  bool in_ignored_block = false;
  std::string ignored_tag;
  bool in_title = false;
  bool in_anchor = false;
  bool in_pre = false;
  bool in_nav = false;
  bool nav_has_link = false;
  bool in_form = false;
  bool in_button = false;
  int skip_nonform_button_depth = 0;
  std::string button_label;
  bool in_row_has_cell = false;
  std::vector<int> list_stack;
  bool last_was_space = true;
  bool truncated = false;

  auto append_raw = [&](std::string_view raw_tag) {
    if (truncated || hidden_depth > 0 || skip_nonform_button_depth > 0) return;
    if (body_out.size() + raw_tag.size() >= kMaxOutputHtmlBytes - 256) {
      truncated = true;
      return;
    }
    body_out.append(raw_tag.data(), raw_tag.size());
  };

  auto append_text = [&](std::string_view txt) {
    if (truncated || hidden_depth > 0 || skip_nonform_button_depth > 0) return;
    std::string decoded = decode_html_entities(txt);
    const CssTextTransform xf = emu ? active_text_transform() : CssTextTransform::kNone;
    if (xf == CssTextTransform::kUpper) {
      for (char &c : decoded) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    } else if (xf == CssTextTransform::kLower) {
      for (char &c : decoded) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (in_button) {
      if (button_label.size() < 32) {
        button_label += decoded;
      }
      return;
    }
    if (in_pre && emu) {
      for (char ch : decoded) {
        if (body_out.size() >= kMaxOutputHtmlBytes - 256) {
          truncated = true;
          return;
        }
        if (ch == '\n') {
          append_raw("<br>");
          last_was_space = true;
        } else if (ch == '\r') {
          continue;
        } else if (ch == ' ' || ch == '\t') {
          body_out.push_back(last_was_space ? '.' : ' ');
          last_was_space = true;
        } else if (static_cast<unsigned char>(ch) >= 0x20u && static_cast<unsigned char>(ch) < 0x7Fu) {
          switch (ch) {
            case '<': body_out += "&lt;"; break;
            case '>': body_out += "&gt;"; break;
            case '&': body_out += "&amp;"; break;
            default: body_out.push_back(ch); break;
          }
          last_was_space = false;
        }
      }
      return;
    }
    for (char ch : decoded) {
      if (body_out.size() >= kMaxOutputHtmlBytes - 256) {
        truncated = true;
        return;
      }
      if (std::isspace(static_cast<unsigned char>(ch))) {
        if (!last_was_space) {
          body_out.push_back(' ');
          last_was_space = true;
        }
      } else if (static_cast<unsigned char>(ch) >= 0x20u && static_cast<unsigned char>(ch) < 0x7Fu) {
        switch (ch) {
          case '<': body_out += "&lt;"; break;
          case '>': body_out += "&gt;"; break;
          case '&': body_out += "&amp;"; break;
          default: body_out.push_back(ch); break;
        }
        last_was_space = false;
      }
    }
  };

  auto pop_css_frame = [&](const CssFrame &f) {
    if (f.hid) {
      if (hidden_depth > 0) --hidden_depth;
      return;
    }
    if (f.strike) append_raw(preserve_rich_inline ? "</s>" : "~");
    if (f.underline && preserve_rich_inline) append_raw("</u>");
    if (f.italic) append_raw(preserve_rich_inline ? "</i>" : "_");
    if (f.bold) append_raw(preserve_rich_inline ? "</b>" : "*");
    if (f.heading_level == 3) {
      append_raw("</h3>");
      last_was_space = true;
    } else if (f.heading_level == 4) {
      append_raw("</h4>");
      last_was_space = true;
    }
  };

  std::size_t pos = 0;
  while (pos < ascii_html.size() && !truncated) {
    const std::size_t lt = ascii_html.find('<', pos);
    const std::string_view text_chunk =
        (lt == std::string::npos) ? std::string_view(ascii_html).substr(pos)
                                  : std::string_view(ascii_html).substr(pos, lt - pos);
    if (!text_chunk.empty()) {
      if (in_title) {
        title += decode_html_entities(text_chunk);
      } else if (!in_ignored_block) {
        append_text(text_chunk);
      }
    }
    if (lt == std::string::npos) break;

    if (ascii_html.compare(lt, 4, "<!--") == 0) {
      const std::size_t end_c = ascii_html.find("-->", lt + 4);
      pos = (end_c == std::string::npos) ? ascii_html.size() : end_c + 3;
      continue;
    }
    const std::size_t gt = ascii_html.find('>', lt + 1);
    if (gt == std::string::npos) break;
    pos = gt + 1;

    std::string_view tag_content = std::string_view(ascii_html).substr(lt + 1, gt - lt - 1);
    if (tag_content.empty() || tag_content[0] == '!' || tag_content[0] == '?') {
      continue;
    }
    const bool closing = (tag_content[0] == '/');
    if (closing) tag_content.remove_prefix(1);
    const bool self_close = !tag_content.empty() && tag_content.back() == '/';
    std::size_t name_end = 0;
    while (name_end < tag_content.size() &&
           !std::isspace(static_cast<unsigned char>(tag_content[name_end])) &&
           tag_content[name_end] != '/') {
      ++name_end;
    }
    const std::string tag = to_lower_ascii(tag_content.substr(0, name_end));
    const std::string_view attrs = tag_content.substr(name_end);

    if (in_ignored_block) {
      if (closing && tag == ignored_tag) {
        in_ignored_block = false;
        ignored_tag.clear();
      }
      continue;
    }

    if (!closing && (tag == "script" || tag == "style" ||
                     (tag == "noscript" && js_executed) ||
                     tag == "iframe" || tag == "template" || tag == "svg" ||
                     tag == "object" || tag == "embed" || tag == "canvas")) {
      if (!self_close) {
        in_ignored_block = true;
        ignored_tag = tag;
      }
      continue;
    }
    if (tag == "noscript") {
      // Unwrap <noscript> contents when JavaScript did not execute!
      continue;
    }
    if (!closing && tag == "meta" && emu) {
      const std::string heq = to_lower_ascii(trim_ascii(extract_attr(attrs, "http-equiv")));
      if (heq == "refresh") {
        const std::string content = extract_attr(attrs, "content");
        const std::string lc = to_lower_ascii(content);
        const std::size_t u = lc.find("url=");
        if (u != std::string::npos) {
          std::string raw_u = trim_ascii(std::string_view(content).substr(u + 4));
          if (raw_u.size() >= 2 &&
              ((raw_u.front() == '\'' && raw_u.back() == '\'') ||
               (raw_u.front() == '"' && raw_u.back() == '"'))) {
            raw_u = raw_u.substr(1, raw_u.size() - 2);
          }
          std::string resolved = resolve_relative_url(base_url, raw_u);
          if (!resolved.empty()) {
            if (to_lower_ascii(resolved).rfind("https://", 0) == 0) {
              resolved = "http://" + resolved.substr(8);
            }
            append_raw("<p><a href=\"" + escape_html_ascii(resolved) +
                       "\">[Redirect]</a></p>");
          }
        }
      }
      continue;
    }

    if (tag == "title") {
      in_title = !closing;
      continue;
    }

    bool css_suppresses_tag_break = false;
    if (emu) {
      if (closing) {
        for (std::size_t idx = css_stack.size(); idx > 0; --idx) {
          if (css_stack[idx - 1].tag == tag) {
            while (css_stack.size() >= idx) {
              CssFrame f = std::move(css_stack.back());
              css_stack.pop_back();
              pop_css_frame(f);
            }
            break;
          }
        }
      } else if (!is_void_html_tag(tag) && !self_close &&
                 css_stack.size() < kMaxCssDomDepth) {
        CssStyleProps resolved;
        if (!css_rules.empty()) {
          const std::string id_lower = to_lower_ascii(trim_ascii(extract_attr(attrs, "id")));
          std::vector<std::string> classes_lower;
          const std::string cls_attr = extract_attr(attrs, "class");
          if (!cls_attr.empty()) {
            std::istringstream iss(cls_attr);
            std::string tok;
            while (iss >> tok && classes_lower.size() < 16) {
              classes_lower.push_back(to_lower_ascii(tok));
            }
          }
          for (const CssRule &r : css_rules) {
            if (css_rule_matches(r, tag, id_lower, classes_lower)) {
              merge_css_props(&resolved, r.props);
            }
          }
        }
        const std::string inline_style = extract_attr(attrs, "style");
        if (!inline_style.empty()) {
          parse_css_declarations(inline_style, &resolved);
        }
        if (has_boolean_html_attr(attrs, "hidden") ||
            to_lower_ascii(trim_ascii(extract_attr(attrs, "aria-hidden"))) == "true") {
          resolved.hidden = true;
        }

        CssFrame frame;
        frame.tag = tag;
        frame.hid = resolved.hidden;
        if (resolved.hidden) {
          ++hidden_depth;
          css_stack.push_back(std::move(frame));
          continue;
        }
        if (hidden_depth == 0) {
          if (resolved.list_item) {
            append_raw("<br>* ");
            last_was_space = true;
            css_suppresses_tag_break = true;
          } else if (resolved.block_break && tag == "span") {
            append_raw("<br>");
            last_was_space = true;
          } else if (tag == "div" || tag == "section" || tag == "article" ||
                     tag == "header" || tag == "main" || tag == "footer" ||
                     tag == "aside" || tag == "figure" || tag == "details") {
            append_raw("<p>");
            last_was_space = true;
            css_suppresses_tag_break = true;
          }
          if (resolved.heading_level == 3 && tag != "h1" && tag != "h2" && tag != "h3" && tag != "h4") {
            append_raw("<h3>");
            frame.heading_level = 3;
            last_was_space = true;
            css_suppresses_tag_break = true;
          } else if (resolved.heading_level == 4 && tag != "h1" && tag != "h2" && tag != "h3" && tag != "h4") {
            append_raw("<h4>");
            frame.heading_level = 4;
            last_was_space = true;
            css_suppresses_tag_break = true;
          }
          if (resolved.bold && tag != "strong" && tag != "b") {
            append_raw(preserve_rich_inline ? "<b>" : "*");
            frame.bold = true;
            last_was_space = false;
          }
          if (resolved.italic && tag != "em" && tag != "i") {
            append_raw(preserve_rich_inline ? "<i>" : "_");
            frame.italic = true;
            last_was_space = false;
          }
          if (resolved.underline && preserve_rich_inline && tag != "u") {
            append_raw("<u>");
            frame.underline = true;
            last_was_space = false;
          }
          if (resolved.strike && tag != "del" && tag != "s") {
            append_raw(preserve_rich_inline ? "<s>" : "~");
            frame.strike = true;
            last_was_space = false;
          }
          frame.text_transform = resolved.text_transform;
        }
        css_stack.push_back(std::move(frame));
      }
    }

    if (hidden_depth > 0) {
      continue;
    }

    if (tag == "body" && !closing && preserve_rich_inline && page_bgcolor.empty()) {
      auto sanitize_color_tok = [](std::string_view raw) -> std::string {
        std::string out;
        std::size_t idx = 0;
        while (idx < raw.size() && (raw[idx] == ' ' || raw[idx] == '\t')) ++idx;
        while (idx < raw.size() && out.size() < 16u) {
          const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(raw[idx++])));
          if (c == '#' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            out.push_back(c);
          } else {
            break;
          }
        }
        return out;
      };
      const std::string bg_attr = sanitize_color_tok(extract_attr(attrs, "bgcolor"));
      if (!bg_attr.empty()) {
        page_bgcolor = bg_attr;
      } else {
        const std::string style_attr = to_lower_ascii(extract_attr(attrs, "style"));
        const std::size_t bpos = style_attr.find("background-color:");
        if (bpos != std::string::npos) {
          page_bgcolor = sanitize_color_tok(std::string_view(style_attr).substr(bpos + 17));
        }
      }
      continue;
    }

    const std::string hw_id =
        (preserve_hw_assets && !closing) ? sanitize_hw_id(extract_attr(attrs, "id")) : std::string{};

    if (tag == "h1" || tag == "h2" || tag == "h3" || tag == "h4") {
      if (closing) {
        append_raw("</" + tag + ">");
      } else if (!hw_id.empty()) {
        append_raw("<" + tag + " id=\"" + hw_id + "\">");
      } else {
        append_raw("<" + tag + ">");
      }
      last_was_space = true;
    } else if (tag == "p") {
      if (!closing && !css_suppresses_tag_break) {
        std::string safe_col;
        const std::string style_attr = to_lower_ascii(extract_attr(attrs, "style"));
        const std::size_t cpos = style_attr.find("color:");
        if (cpos != std::string::npos) {
          std::size_t vpos = cpos + 6;
          while (vpos < style_attr.size() &&
                 (style_attr[vpos] == ' ' || style_attr[vpos] == '\t')) {
            ++vpos;
          }
          while (vpos < style_attr.size() && safe_col.size() < 16u) {
            const char c = style_attr[vpos++];
            if (c == '#' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
              safe_col.push_back(c);
            } else {
              break;
            }
          }
        }
        std::string ptag = "<p";
        if (!hw_id.empty()) {
          ptag += " id=\"" + hw_id + "\"";
        }
        if (!safe_col.empty()) {
          ptag += " style=\"color:" + safe_col + "\"";
        }
        ptag += ">";
        append_raw(ptag);
      }
      last_was_space = true;
    } else if (tag == "blink" || tag == "marquee") {
      append_raw(closing ? "</" + tag + ">" : "<" + tag + ">");
    } else if (tag == "frame" && !closing) {
      const std::string src = extract_attr(attrs, "src");
      std::string resolved = resolve_relative_url(base_url, src);
      if (!resolved.empty()) {
        if (to_lower_ascii(resolved).rfind("https://", 0) == 0) {
          resolved = "http://" + resolved.substr(8);
        }
        std::string fname = trim_ascii(extract_attr(attrs, "name"));
        if (fname.size() > 24u) {
          fname.resize(24u);
        }
        std::string out = "<frame";
        if (!fname.empty()) {
          out += " name=\"" + escape_html_ascii(fname) + "\"";
        }
        out += " src=\"" + escape_html_ascii(resolved) + "\">";
        append_raw(out);
        last_was_space = true;
      }
    } else if (tag == "br") {
      append_raw("<br>");
      last_was_space = true;
    } else if (tag == "tr") {
      if (!closing) {
        append_raw("<br>");
        in_row_has_cell = false;
        last_was_space = true;
      }
    } else if (tag == "a") {
      if (closing) {
        if (in_anchor) {
          append_raw("</a>");
          in_anchor = false;
        }
      } else {
        const std::string href = extract_attr(attrs, "href");
        std::string resolved = resolve_relative_url(base_url, href);
        if (!resolved.empty()) {
          if (to_lower_ascii(resolved).rfind("https://", 0) == 0) {
            resolved = "http://" + resolved.substr(8);
          }
          if (in_nav && emu && nav_has_link) {
            append_raw(" | ");
          }
          if (in_anchor) {
            append_raw("</a>");
          }
          append_raw("<a href=\"" + escape_html_ascii(resolved) + "\">");
          in_anchor = true;
          if (in_nav) nav_has_link = true;
        }
      }
    } else if (tag == "form") {
      if (closing) {
        if (in_form) {
          append_raw("</form>");
          in_form = false;
        }
      } else {
        const std::string action = extract_attr(attrs, "action");
        std::string resolved = action.empty() ? ("http://" + guest_host + base_url.path)
                                              : resolve_relative_url(base_url, action);
        if (!resolved.empty()) {
          if (to_lower_ascii(resolved).rfind("https://", 0) == 0) {
            resolved = "http://" + resolved.substr(8);
          }
          append_raw("<form action=\"" + escape_html_ascii(resolved) + "\" method=\"get\">");
          in_form = true;
        }
      }
    } else if (tag == "input" && !closing) {
      const std::string type = to_lower_ascii(trim_ascii(extract_attr(attrs, "type")));
      const std::string name = extract_attr(attrs, "name");
      const std::string val = extract_attr(attrs, "value");
      if (type == "submit" || type == "text" || type == "search" || type.empty()) {
        const std::string mapped_type = (type == "submit") ? "submit" : "text";
        std::string inp = "<input type=\"" + mapped_type + "\"";
        if (!name.empty()) inp += " name=\"" + escape_html_ascii(name) + "\"";
        if (!val.empty()) inp += " value=\"" + escape_html_ascii(val) + "\"";
        inp += ">";
        append_raw(inp);
        last_was_space = true;
      }
    } else if (tag == "picture") {
      pending_picture_src.clear();
    } else if (tag == "source" && !closing) {
      if (pending_picture_src.empty()) {
        const std::string ss = extract_attr(attrs, "srcset");
        const std::string picked = !ss.empty() ? pick_smallest_srcset_url(ss)
                                               : extract_attr(attrs, "src");
        if (!picked.empty()) {
          pending_picture_src = picked;
        }
      }
    } else if (tag == "img" && !closing) {
      std::string src = extract_attr(attrs, "src");
      if (src.empty() || to_lower_ascii(src).rfind("data:", 0) == 0) {
        const std::string ds = extract_attr(attrs, "data-src");
        if (!ds.empty()) src = ds;
      }
      if (src.empty() || to_lower_ascii(src).rfind("data:", 0) == 0) {
        const std::string dl = extract_attr(attrs, "data-lazy-src");
        if (!dl.empty()) src = dl;
      }
      if (src.empty() || to_lower_ascii(src).rfind("data:", 0) == 0) {
        const std::string dor = extract_attr(attrs, "data-original");
        if (!dor.empty()) src = dor;
      }
      if (src.empty() || to_lower_ascii(src).rfind("data:", 0) == 0) {
        const std::string ss = extract_attr(attrs, "srcset");
        if (!ss.empty()) src = pick_smallest_srcset_url(ss);
      }
      if ((src.empty() || to_lower_ascii(src).rfind("data:", 0) == 0) &&
          !pending_picture_src.empty()) {
        src = pending_picture_src;
      }
      pending_picture_src.clear();
      std::string alt = trim_ascii(extract_attr(attrs, "alt"));
      if (alt.empty()) alt = "Image";
      if (alt.size() > 28) alt.resize(28);
      const std::string resolved_img = resolve_relative_url(base_url, src);
      if (!cfg.images_enabled) {
        append_raw("[IMG: " + escape_html_ascii(alt) + "] ");
        last_was_space = true;
      } else if (cfg.image_mode == RetroImageMode::kOff || resolved_img.empty()) {
        append_raw("[IMG: " + escape_html_ascii(alt) + "] ");
        last_was_space = true;
      } else {
        const std::string tok = register_image_token(resolved_img, alt, page_back_url);
        const std::string img_href = "http://" + guest_host + "/__c64img/" + tok;
        if (in_anchor) {
          append_raw("</a>");
          in_anchor = false;
        }
        append_raw("<a href=\"" + escape_html_ascii(img_href) + "\">[IMG: " +
                   escape_html_ascii(alt) + "]</a> ");
        last_was_space = true;
      }
    } else if (tag == "ol") {
      if (!closing) {
        list_stack.push_back(0);
      } else if (!list_stack.empty()) {
        list_stack.pop_back();
      }
    } else if (tag == "ul") {
      if (!closing) {
        list_stack.push_back(-1);
      } else if (!list_stack.empty()) {
        list_stack.pop_back();
      }
    } else if (tag == "li") {
      if (!closing) {
        if (emu && !list_stack.empty() && list_stack.back() >= 0) {
          ++list_stack.back();
          append_raw("<br>" + std::to_string(list_stack.back()) + ". ");
        } else if (emu) {
          append_raw("<br>* ");
        } else {
          append_raw("<li>");
        }
        last_was_space = true;
      }
    } else if (emu) {
      if (tag == "h5" || tag == "h6") {
        append_raw(closing ? "</h4>" : "<h4>");
        last_was_space = true;
      } else if (tag == "hr") {
        append_raw("<br>------------------------------------<br>");
        last_was_space = true;
      } else if (tag == "caption") {
        append_raw(closing ? "</h4>" : "<h4>");
        last_was_space = true;
      } else if (tag == "th" || tag == "td") {
        if (!closing) {
          if (in_row_has_cell) {
            append_raw(" | ");
          }
          in_row_has_cell = true;
          last_was_space = true;
        }
      } else if (tag == "dl") {
        if (!closing) append_raw("<p>");
        last_was_space = true;
      } else if (tag == "dt") {
        append_raw(closing ? "]" : "<br>[");
        last_was_space = closing;
      } else if (tag == "dd") {
        if (!closing) {
          append_raw("<br>- ");
          last_was_space = true;
        }
      } else if (tag == "pre") {
        in_pre = !closing;
        append_raw("<br>");
        last_was_space = true;
      } else if (tag == "blockquote") {
        append_raw(closing ? "<br>" : "<br>| ");
        last_was_space = true;
      } else if (tag == "strong" || tag == "b") {
        append_raw(preserve_rich_inline ? (closing ? "</b>" : "<b>") : "*");
        last_was_space = false;
      } else if (tag == "em" || tag == "i") {
        append_raw(preserve_rich_inline ? (closing ? "</i>" : "<i>") : "_");
        last_was_space = false;
      } else if (tag == "u") {
        if (preserve_rich_inline) {
          append_raw(closing ? "</u>" : "<u>");
          last_was_space = false;
        }
      } else if (tag == "code" || tag == "kbd" || tag == "samp") {
        append_raw(preserve_rich_inline ? (closing ? "</code>" : "<code>") : "`");
        last_was_space = false;
      } else if (tag == "del" || tag == "s") {
        append_raw(preserve_rich_inline ? (closing ? "</s>" : "<s>") : "~");
        last_was_space = false;
      } else if (tag == "mark") {
        if (preserve_rich_inline) {
          append_raw(closing ? "</mark>" : "<mark>");
          last_was_space = false;
        }
      } else if (tag == "sup") {
        if (!closing) append_raw("^");
      } else if (tag == "sub") {
        if (!closing) append_raw("_");
      } else if (tag == "q") {
        append_raw("\"");
        last_was_space = false;
      } else if (tag == "nav") {
        if (!closing) {
          in_nav = true;
          nav_has_link = false;
          append_raw("<p>");
        } else {
          in_nav = false;
          append_raw("<br>");
        }
        last_was_space = true;
      } else if (tag == "header" || tag == "main" || tag == "article" ||
                 tag == "section" || tag == "footer" || tag == "aside" ||
                 tag == "div" || tag == "figure" || tag == "details") {
        if (!closing && !css_suppresses_tag_break) append_raw("<p>");
        last_was_space = true;
      } else if (tag == "figcaption") {
        append_raw(closing ? "]<br>" : "<br>[Caption: ");
        last_was_space = true;
      } else if (tag == "summary") {
        append_raw(closing ? "<br>" : "<p>+ ");
        last_was_space = true;
      } else if (tag == "button") {
        if (!closing) {
          const std::string btype = to_lower_ascii(extract_attr(attrs, "type"));
          const std::string js_hid_str = trim_ascii(extract_attr(attrs, "data-c64js-handler"));
          std::string js_link;
          if (!js_hid_str.empty() && js_handler_links != nullptr) {
            const int hid = std::atoi(js_hid_str.c_str());
            const auto it = js_handler_links->find(hid);
            if (it != js_handler_links->end()) {
              js_link = it->second;
            }
          }
          const std::string onclick = extract_attr(attrs, "onclick");
          const std::string nav_raw = extract_onclick_nav_url(onclick);
          std::string nav_resolved =
              nav_raw.empty() ? std::string{} : resolve_relative_url(base_url, nav_raw);
          if (!js_link.empty()) {
            onclick_button_href = js_link;
            in_onclick_button = true;
            in_button = true;
            button_label.clear();
          } else if (!nav_resolved.empty()) {
            if (to_lower_ascii(nav_resolved).rfind("https://", 0) == 0) {
              nav_resolved = "http://" + nav_resolved.substr(8);
            }
            onclick_button_href = nav_resolved;
            in_onclick_button = true;
            in_button = true;
            button_label.clear();
          } else if (in_form && btype != "button") {
            in_onclick_button = false;
            in_button = true;
            button_label.clear();
          } else {
            ++skip_nonform_button_depth;
          }
        } else if (skip_nonform_button_depth > 0) {
          --skip_nonform_button_depth;
        } else if (in_button) {
          in_button = false;
          std::string lbl = trim_ascii(button_label);
          if (lbl.empty()) lbl = "Go";
          if (in_onclick_button && !onclick_button_href.empty()) {
            append_raw("<a href=\"" + escape_html_ascii(onclick_button_href) +
                       "\">[" + escape_html_ascii(lbl) + "]</a> ");
            in_onclick_button = false;
            onclick_button_href.clear();
          } else {
            append_raw("<input type=\"submit\" value=\"" + escape_html_ascii(lbl) + "\">");
          }
          last_was_space = true;
        }
      } else if (tag == "textarea" && !closing && in_form) {
        const std::string name = extract_attr(attrs, "name");
        std::string inp = "<input type=\"text\"";
        if (!name.empty()) inp += " name=\"" + escape_html_ascii(name) + "\"";
        inp += ">";
        append_raw(inp);
        last_was_space = true;
      } else if (tag == "video" && !closing) {
        append_raw("[VIDEO] ");
        last_was_space = true;
      } else if (tag == "audio" && !closing) {
        append_raw("[AUDIO] ");
        last_was_space = true;
      }
    }
  }

  while (!css_stack.empty()) {
    CssFrame f = std::move(css_stack.back());
    css_stack.pop_back();
    pop_css_frame(f);
  }
  if (in_anchor) {
    body_out += "</a>";
  }
  if (in_form) {
    body_out += "</form>";
  }
  // Tier-1 Zero-JS Hydration: when a modern mobile/SPA page has almost no
  // visible HTML body text, extract safe structured text/links from JSON-LD
  // and __NEXT_DATA__ / __NUXT_DATA__ payloads.
  if (emu && body_out.size() < 80) {
    const std::string hydrated =
        extract_tier1_json_hydration(ascii_html, base_url, guest_host);
    if (!hydrated.empty()) {
      body_out += hydrated;
    }
  }
  if (truncated) {
    body_out += "<p>[Page truncated for C64 memory]";
  }
  if (preserve_hw_assets) {
    if (!hw_pass_css.empty() &&
        body_out.size() + hw_pass_css.size() + 20 < kMaxOutputHtmlBytes) {
      body_out += "<style>";
      body_out += hw_pass_css;
      body_out += "</style>";
    }
    if (!hw_pass_js.empty() &&
        body_out.size() + hw_pass_js.size() + 20 < kMaxOutputHtmlBytes) {
      body_out += "<script>";
      body_out += hw_pass_js;
      body_out += "</script>";
    }
  }

  std::string final_html;
  final_html.reserve(body_out.size() + 128);
  final_html += "<html><head><title>";
  final_html += escape_html_ascii(trim_ascii(title).empty() ? guest_host : trim_ascii(title));
  final_html += "</title></head>";
  if (preserve_rich_inline && !page_bgcolor.empty()) {
    final_html += "<body bgcolor=\"" + page_bgcolor + "\">";
  } else {
    final_html += "<body>";
  }
  final_html += body_out;
  final_html += "</body></html>";
  return final_html;
}

// ===========================================================================
// HTTP response builders & upstream fetcher
// ===========================================================================

std::string RetroNetProxy::build_http_response(int status_code,
                                                std::string_view status_text,
                                                std::string_view html_body,
                                                bool head_only,
                                                std::string_view upstream_scheme,
                                                std::string_view extra_headers) {
  return build_binary_http_response(status_code, status_text,
                                    "text/html; charset=us-ascii", html_body,
                                    head_only, upstream_scheme, extra_headers);
}

std::string RetroNetProxy::build_binary_http_response(
    int status_code, std::string_view status_text,
    std::string_view content_type, std::string_view payload,
    bool head_only, std::string_view upstream_scheme,
    std::string_view extra_headers) {
  std::ostringstream oss;
  oss << "HTTP/1.0 " << status_code << " " << status_text << "\r\n"
      << "Content-Type: " << content_type << "\r\n"
      << "Content-Length: " << payload.size() << "\r\n";
  if (upstream_scheme == "https" || upstream_scheme == "http") {
    oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
  }
  if (!extra_headers.empty()) {
    oss << extra_headers;
  }
  oss << "Connection: close\r\n"
      << "\r\n";
  std::string out = oss.str();
  if (!head_only && !payload.empty()) {
    out.append(payload.data(), payload.size());
  }
  return out;
}

namespace {

struct LabColor {
  double l;
  double a;
  double b;
};

struct RgbByte {
  uint8_t r;
  uint8_t g;
  uint8_t b;
};

// Pepto/Colodore VIC-II 16-color sRGB reference palette (clean-room).
constexpr std::array<RgbByte, 16> kVicPaletteRgb = {{
    {0, 0, 0},       {255, 255, 255}, {136, 0, 0},     {170, 255, 238},
    {204, 68, 204},  {0, 204, 85},    {0, 0, 170},     {238, 238, 119},
    {221, 136, 85},  {102, 68, 0},    {255, 119, 119}, {51, 51, 51},
    {119, 119, 119}, {170, 255, 102}, {0, 136, 255},   {187, 187, 187},
}};

double srgb_to_linear(uint8_t ch) {
  const double v = static_cast<double>(ch) / 255.0;
  return (v <= 0.04045) ? (v / 12.92) : std::pow((v + 0.055) / 1.055, 2.4);
}

LabColor rgb_to_lab(uint8_t r, uint8_t g, uint8_t b) {
  const double rl = srgb_to_linear(r);
  const double gl = srgb_to_linear(g);
  const double bl = srgb_to_linear(b);
  // D65 sRGB -> XYZ
  double x = (rl * 0.4124564 + gl * 0.3575761 + bl * 0.1804375) / 0.95047;
  double y = (rl * 0.2126729 + gl * 0.7151522 + bl * 0.0721750);
  double z = (rl * 0.0193339 + gl * 0.1191920 + bl * 0.9503041) / 1.08883;
  auto f = [](double t) {
    return (t > 0.008856) ? std::cbrt(t) : (7.787 * t + 16.0 / 116.0);
  };
  x = f(x);
  y = f(y);
  z = f(z);
  return {116.0 * y - 16.0, 500.0 * (x - y), 200.0 * (y - z)};
}

double lab_dist2(const LabColor &a, const LabColor &b) {
  const double dl = a.l - b.l;
  const double da = a.a - b.a;
  const double db = a.b - b.b;
  return dl * dl + da * da + db * db;
}

const std::array<LabColor, 16> &vic_palette_lab() {
  static const std::array<LabColor, 16> kLab = []() {
    std::array<LabColor, 16> t{};
    for (std::size_t i = 0; i < 16; ++i) {
      t[i] = rgb_to_lab(kVicPaletteRgb[i].r, kVicPaletteRgb[i].g, kVicPaletteRgb[i].b);
    }
    return t;
  }();
  return kLab;
}

bool valid_decoded_image(const DecodedRetroImage &image) {
  if (image.width <= 0 || image.height <= 0) {
    return false;
  }
  const uint64_t expected =
      static_cast<uint64_t>(image.width) * static_cast<uint64_t>(image.height) * 4ull;
  return expected == image.rgba.size();
}

void sample_image_rgb(const DecodedRetroImage &img, int dx, int dy, int dst_w,
                      int dst_h, uint8_t *r, uint8_t *g, uint8_t *b) {
  const int sx = std::clamp((dx * img.width) / dst_w, 0, img.width - 1);
  const int sy = std::clamp((dy * img.height) / dst_h, 0, img.height - 1);
  const std::size_t off =
      static_cast<std::size_t>(sy * img.width + sx) * 4u;
  const uint8_t a = img.rgba[off + 3];
  // Composite alpha cleanly over black background.
  *r = static_cast<uint8_t>((static_cast<uint32_t>(img.rgba[off + 0]) * a) / 255u);
  *g = static_cast<uint8_t>((static_cast<uint32_t>(img.rgba[off + 1]) * a) / 255u);
  *b = static_cast<uint8_t>((static_cast<uint32_t>(img.rgba[off + 2]) * a) / 255u);
}

std::string build_negotiated_image_response(const DecodedRetroImage &decoded,
                                            std::string_view accept_hdr,
                                            RetroImageMode default_mode,
                                            int width_cols,
                                            const std::string &alt_text,
                                            const std::string &back_url,
                                            bool head_only,
                                            std::string_view upstream_scheme) {
  const std::string acc = to_lower_ascii(accept_hdr);
  if (acc.find("image/x-c128-vdc-interlace") != std::string::npos) {
    std::vector<uint8_t> vdc;
    if (RetroNetProxy::encode_image_to_vdc(decoded, true, &vdc)) {
      std::ostringstream oss;
      oss << "HTTP/1.0 200 OK\r\n"
          << "Content-Type: image/x-c128-vdc-interlace\r\n"
          << "Content-Length: " << vdc.size() << "\r\n";
      if (upstream_scheme == "https" || upstream_scheme == "http") {
        oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
      }
      oss << "Connection: close\r\n\r\n";
      std::string resp = oss.str();
      if (!head_only) {
        resp.append(reinterpret_cast<const char *>(vdc.data()), vdc.size());
      }
      return resp;
    }
  }
  if (acc.find("image/x-c128-vdc") != std::string::npos) {
    std::vector<uint8_t> vdc;
    if (RetroNetProxy::encode_image_to_vdc(decoded, false, &vdc)) {
      std::ostringstream oss;
      oss << "HTTP/1.0 200 OK\r\n"
          << "Content-Type: image/x-c128-vdc\r\n"
          << "Content-Length: " << vdc.size() << "\r\n";
      if (upstream_scheme == "https" || upstream_scheme == "http") {
        oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
      }
      oss << "Connection: close\r\n\r\n";
      std::string resp = oss.str();
      if (!head_only) {
        resp.append(reinterpret_cast<const char *>(vdc.data()), vdc.size());
      }
      return resp;
    }
  }
  if (acc.find("image/x-c64-koala") != std::string::npos) {
    std::vector<uint8_t> koala;
    if (RetroNetProxy::encode_image_to_koala(decoded, &koala)) {
      return [&]() {
        std::ostringstream oss;
        oss << "HTTP/1.0 200 OK\r\n"
            << "Content-Type: image/x-c64-koala\r\n"
            << "Content-Length: " << koala.size() << "\r\n";
        if (upstream_scheme == "https" || upstream_scheme == "http") {
          oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
        }
        oss << "Connection: close\r\n\r\n";
        std::string resp = oss.str();
        if (!head_only) {
          resp.append(reinterpret_cast<const char *>(koala.data()), koala.size());
        }
        return resp;
      }();
    }
  }
  if (acc.find("image/x-c64-hires") != std::string::npos) {
    std::vector<uint8_t> hires;
    if (RetroNetProxy::encode_image_to_hires(decoded, &hires)) {
      std::ostringstream oss;
      oss << "HTTP/1.0 200 OK\r\n"
          << "Content-Type: image/x-c64-hires\r\n"
          << "Content-Length: " << hires.size() << "\r\n";
      if (upstream_scheme == "https" || upstream_scheme == "http") {
        oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
      }
      oss << "Connection: close\r\n\r\n";
      std::string resp = oss.str();
      if (!head_only) {
        resp.append(reinterpret_cast<const char *>(hires.data()), hires.size());
      }
      return resp;
    }
  }
  if (acc.find("image/x-c64-sprite") != std::string::npos) {
    std::vector<uint8_t> spr;
    uint8_t spr_color = 1u;
    if (RetroNetProxy::encode_image_to_sprite(decoded, &spr, &spr_color)) {
      std::ostringstream oss;
      oss << "HTTP/1.0 200 OK\r\n"
          << "Content-Type: image/x-c64-sprite\r\n"
          << "Content-Length: " << spr.size() << "\r\n";
      if (upstream_scheme == "https" || upstream_scheme == "http") {
        oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
      }
      oss << "X-C64ermu-Sprite-Color: " << static_cast<unsigned>(spr_color) << "\r\n"
          << "Connection: close\r\n\r\n";
      std::string resp = oss.str();
      if (!head_only) {
        resp.append(reinterpret_cast<const char *>(spr.data()), spr.size());
      }
      return resp;
    }
  }

  RetroImageMode eff_mode = default_mode;
  if (acc.find("text/x-petscii") != std::string::npos) {
    eff_mode = RetroImageMode::kPetscii;
  } else if (acc.find("text/plain") != std::string::npos &&
             acc.find("text/html") == std::string::npos) {
    eff_mode = RetroImageMode::kAscii;
  }
  const std::string art_html = RetroNetProxy::render_image_to_retro_html(
      decoded, eff_mode, width_cols, alt_text, back_url);
  std::ostringstream oss;
  oss << "HTTP/1.0 200 OK\r\n"
      << "Content-Type: text/html; charset=us-ascii\r\n"
      << "Content-Length: " << art_html.size() << "\r\n";
  if (upstream_scheme == "https" || upstream_scheme == "http") {
    oss << "X-C64ermu-Upstream-Scheme: " << upstream_scheme << "\r\n";
  }
  oss << "Connection: close\r\n\r\n";
  std::string resp = oss.str();
  if (!head_only) {
    resp += art_html;
  }
  return resp;
}

} // namespace

uint8_t RetroNetProxy::map_rgb_to_c64_color(uint8_t r, uint8_t g, uint8_t b) {
  const auto &pal = vic_palette_lab();
  const LabColor target = rgb_to_lab(r, g, b);
  uint8_t best_idx = 0;
  double best_d = lab_dist2(target, pal[0]);
  for (uint8_t i = 1; i < 16; ++i) {
    const double d = lab_dist2(target, pal[i]);
    if (d < best_d) {
      best_d = d;
      best_idx = i;
    }
  }
  return best_idx;
}

uint8_t RetroNetProxy::ensure_c64_contrast(uint8_t fg, uint8_t bg) {
  const auto &pal = vic_palette_lab();
  const uint8_t f = static_cast<uint8_t>(fg & 0x0Fu);
  const uint8_t b = static_cast<uint8_t>(bg & 0x0Fu);
  // Delta-E76 >= 35 (d^2 >= 1225) AND lightness delta |dL*| >= 25 ensures
  // genuinely readable VIC-II text (catches e.g. yellow/cyan on white).
  if (f != b && lab_dist2(pal[f], pal[b]) >= 1225.0 &&
      std::fabs(pal[f].l - pal[b].l) >= 25.0) {
    return f;
  }
  uint8_t best_idx = (b == 0u) ? 1u : 0u;
  double best_d = lab_dist2(pal[best_idx], pal[b]);
  for (uint8_t i = 0; i < 16; ++i) {
    if (i == b) continue;
    const double d = lab_dist2(pal[i], pal[b]);
    if (d > best_d) {
      best_d = d;
      best_idx = i;
    }
  }
  return best_idx;
}

bool RetroNetProxy::encode_image_to_koala(const DecodedRetroImage &image,
                                           std::vector<uint8_t> *out) {
  if (!out || !valid_decoded_image(image)) {
    if (out) out->clear();
    return false;
  }
  const auto &pal = vic_palette_lab();
  constexpr int kW = 160;
  constexpr int kH = 200;
  std::vector<uint8_t> idx_img(static_cast<std::size_t>(kW * kH), 0u);
  std::array<uint32_t, 16> global_hist{};
  for (int y = 0; y < kH; ++y) {
    for (int x = 0; x < kW; ++x) {
      uint8_t r = 0, g = 0, b = 0;
      sample_image_rgb(image, x, y, kW, kH, &r, &g, &b);
      const uint8_t c = map_rgb_to_c64_color(r, g, b);
      idx_img[static_cast<std::size_t>(y * kW + x)] = c;
      ++global_hist[c];
    }
  }
  uint8_t bg = 0u;
  for (uint8_t i = 1; i < 16; ++i) {
    if (global_hist[i] > global_hist[bg]) {
      bg = i;
    }
  }

  out->assign(kKoalaBytes, 0u);
  (*out)[0] = 0x00u;
  (*out)[1] = 0x60u;
  (*out)[10002] = bg;

  for (int cy = 0; cy < 25; ++cy) {
    for (int cx = 0; cx < 40; ++cx) {
      const int cell = cy * 40 + cx;
      std::array<uint16_t, 16> hist{};
      for (int py = 0; py < 8; ++py) {
        for (int px = 0; px < 4; ++px) {
          const uint8_t c = idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 4 + px))];
          if (c != bg) ++hist[c];
        }
      }
      uint8_t c1 = bg, c2 = bg, c3 = bg;
      auto pick_next = [&]() -> uint8_t {
        uint8_t best = bg;
        uint16_t best_cnt = 0;
        for (uint8_t i = 0; i < 16; ++i) {
          if (hist[i] > best_cnt) {
            best_cnt = hist[i];
            best = i;
          }
        }
        if (best_cnt > 0) hist[best] = 0;
        return best;
      };
      c1 = pick_next();
      c2 = pick_next();
      c3 = pick_next();
      const std::array<uint8_t, 4> slot_col = {bg, c1, c2, c3};

      (*out)[8002u + static_cast<std::size_t>(cell)] =
          static_cast<uint8_t>((c1 << 4) | (c2 & 0x0Fu));
      (*out)[9002u + static_cast<std::size_t>(cell)] = static_cast<uint8_t>(c3 & 0x0Fu);

      for (int py = 0; py < 8; ++py) {
        uint8_t byte_val = 0u;
        for (int px = 0; px < 4; ++px) {
          const uint8_t orig =
              idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 4 + px))];
          uint8_t best_s = 0u;
          double best_d = lab_dist2(pal[orig], pal[slot_col[0]]);
          for (uint8_t s = 1; s < 4; ++s) {
            const double d = lab_dist2(pal[orig], pal[slot_col[s]]);
            if (d < best_d) {
              best_d = d;
              best_s = s;
            }
          }
          byte_val = static_cast<uint8_t>((byte_val << 2) | best_s);
        }
        (*out)[2u + static_cast<std::size_t>(cell * 8 + py)] = byte_val;
      }
    }
  }
  return true;
}

bool RetroNetProxy::encode_image_to_hires(const DecodedRetroImage &image,
                                           std::vector<uint8_t> *out) {
  if (!out || !valid_decoded_image(image)) {
    if (out) out->clear();
    return false;
  }
  const auto &pal = vic_palette_lab();
  constexpr int kW = 320;
  constexpr int kH = 200;
  std::vector<uint8_t> idx_img(static_cast<std::size_t>(kW * kH), 0u);
  for (int y = 0; y < kH; ++y) {
    for (int x = 0; x < kW; ++x) {
      uint8_t r = 0, g = 0, b = 0;
      sample_image_rgb(image, x, y, kW, kH, &r, &g, &b);
      idx_img[static_cast<std::size_t>(y * kW + x)] = map_rgb_to_c64_color(r, g, b);
    }
  }

  out->assign(kHiResBytes, 0u);
  for (int cy = 0; cy < 25; ++cy) {
    for (int cx = 0; cx < 40; ++cx) {
      const int cell = cy * 40 + cx;
      std::array<uint16_t, 16> hist{};
      for (int py = 0; py < 8; ++py) {
        for (int px = 0; px < 8; ++px) {
          ++hist[idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 8 + px))]];
        }
      }
      uint8_t bg_c = 0u;
      for (uint8_t i = 1; i < 16; ++i) {
        if (hist[i] > hist[bg_c]) bg_c = i;
      }
      uint8_t fg_c = bg_c;
      uint16_t fg_cnt = 0u;
      for (uint8_t i = 0; i < 16; ++i) {
        if (i != bg_c && hist[i] > fg_cnt) {
          fg_cnt = hist[i];
          fg_c = i;
        }
      }
      const bool multi = (fg_cnt > 0u);
      fg_c = ensure_c64_contrast(fg_c, bg_c);
      (*out)[8000u + static_cast<std::size_t>(cell)] =
          static_cast<uint8_t>((fg_c << 4) | (bg_c & 0x0Fu));
      if (!multi) {
        continue; // Uniform cell: leave bitmap 0 -> renders purely in bg_c.
      }
      for (int py = 0; py < 8; ++py) {
        uint8_t byte_val = 0u;
        for (int px = 0; px < 8; ++px) {
          const uint8_t orig =
              idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 8 + px))];
          const double d_fg = lab_dist2(pal[orig], pal[fg_c]);
          const double d_bg = lab_dist2(pal[orig], pal[bg_c]);
          byte_val = static_cast<uint8_t>((byte_val << 1) | ((d_fg < d_bg) ? 1u : 0u));
        }
        (*out)[static_cast<std::size_t>(cell * 8 + py)] = byte_val;
      }
    }
  }
  return true;
}

bool RetroNetProxy::encode_image_to_sprite(const DecodedRetroImage &image,
                                            std::vector<uint8_t> *out,
                                            uint8_t *out_color) {
  if (!out || !valid_decoded_image(image)) {
    if (out) out->clear();
    return false;
  }
  const auto &pal = vic_palette_lab();
  constexpr int kW = 24;
  constexpr int kH = 21;
  std::array<uint8_t, kW * kH> idx_img{};
  std::array<uint16_t, 16> border_hist{};
  std::array<uint16_t, 16> all_hist{};

  for (int y = 0; y < kH; ++y) {
    for (int x = 0; x < kW; ++x) {
      uint8_t r = 0, g = 0, b = 0;
      sample_image_rgb(image, x, y, kW, kH, &r, &g, &b);
      const uint8_t c = map_rgb_to_c64_color(r, g, b);
      idx_img[static_cast<std::size_t>(y * kW + x)] = c;
      ++all_hist[c];
      if (x == 0 || x == kW - 1 || y == 0 || y == kH - 1) {
        ++border_hist[c];
      }
    }
  }
  uint8_t bg_c = 0u;
  for (uint8_t i = 1; i < 16; ++i) {
    if (border_hist[i] > border_hist[bg_c]) bg_c = i;
  }
  uint8_t fg_c = bg_c;
  uint16_t fg_cnt = 0u;
  for (uint8_t i = 0; i < 16; ++i) {
    if (i != bg_c && all_hist[i] > fg_cnt) {
      fg_cnt = all_hist[i];
      fg_c = i;
    }
  }
  fg_c = ensure_c64_contrast(fg_c, bg_c);
  out->assign(kSpriteBytes, 0u);
  if (fg_cnt > 0u) {
    for (int y = 0; y < kH; ++y) {
      for (int bx = 0; bx < 3; ++bx) {
        uint8_t byte_val = 0u;
        for (int bit = 0; bit < 8; ++bit) {
          const uint8_t orig =
              idx_img[static_cast<std::size_t>(y * kW + bx * 8 + bit)];
          const double d_fg = lab_dist2(pal[orig], pal[fg_c]);
          const double d_bg = lab_dist2(pal[orig], pal[bg_c]);
          byte_val = static_cast<uint8_t>((byte_val << 1) | ((d_fg < d_bg) ? 1u : 0u));
        }
        (*out)[static_cast<std::size_t>(y * 3 + bx)] = byte_val;
      }
    }
  }
  if (out_color) {
    *out_color = fg_c;
  }
  return true;
}

bool RetroNetProxy::encode_image_to_vdc(const DecodedRetroImage &image,
                                         bool interlaced,
                                         std::vector<uint8_t> *out) {
  if (!out || !valid_decoded_image(image)) {
    if (out) out->clear();
    return false;
  }
  struct VdcRgb { uint8_t r, g, b; };
  static constexpr std::array<VdcRgb, 16> kVdcRgbiPalette = {{
      {0x00, 0x00, 0x00}, {0x55, 0x55, 0x55}, {0x00, 0x00, 0xAA}, {0x55, 0x55, 0xFF},
      {0x00, 0xAA, 0x00}, {0x55, 0xFF, 0x55}, {0x00, 0xAA, 0xAA}, {0x55, 0xFF, 0xFF},
      {0xAA, 0x00, 0x00}, {0xFF, 0x55, 0x55}, {0xAA, 0x00, 0xAA}, {0xFF, 0x55, 0xFF},
      {0xAA, 0xAA, 0x00}, {0xFF, 0xFF, 0x55}, {0xAA, 0xAA, 0xAA}, {0xFF, 0xFF, 0xFF},
  }};
  static const std::array<LabColor, 16> kVdcLab = []() {
    std::array<LabColor, 16> t{};
    for (std::size_t i = 0; i < 16; ++i) {
      t[i] = rgb_to_lab(kVdcRgbiPalette[i].r, kVdcRgbiPalette[i].g, kVdcRgbiPalette[i].b);
    }
    return t;
  }();

  const int kW = 640;
  const int kH = interlaced ? 400 : 200;
  const int kRows = interlaced ? 50 : 25;
  const int kCols = 80;
  const std::size_t bmp_bytes = static_cast<std::size_t>(kCols * kH);
  const std::size_t attr_bytes = static_cast<std::size_t>(kCols * kRows);
  const std::size_t total_bytes = 6u + bmp_bytes + attr_bytes;

  std::vector<uint8_t> idx_img(static_cast<std::size_t>(kW * kH), 0u);
  std::array<uint32_t, 16> global_hist{};
  for (int y = 0; y < kH; ++y) {
    for (int x = 0; x < kW; ++x) {
      uint8_t r = 0, g = 0, b = 0;
      sample_image_rgb(image, x, y, kW, kH, &r, &g, &b);
      const LabColor target = rgb_to_lab(r, g, b);
      uint8_t best = 0u;
      double best_d = lab_dist2(target, kVdcLab[0]);
      for (uint8_t i = 1; i < 16; ++i) {
        const double d = lab_dist2(target, kVdcLab[i]);
        if (d < best_d) {
          best_d = d;
          best = i;
        }
      }
      idx_img[static_cast<std::size_t>(y * kW + x)] = best;
      ++global_hist[best];
    }
  }

  uint8_t global_bg = 0u;
  for (uint8_t i = 1; i < 16; ++i) {
    if (global_hist[i] > global_hist[global_bg]) {
      global_bg = i;
    }
  }

  out->assign(total_bytes, 0u);
  (*out)[0] = 'V';
  (*out)[1] = 'D';
  (*out)[2] = 'C';
  (*out)[3] = '1';
  (*out)[4] = interlaced ? 0x03u : 0x01u;
  (*out)[5] = static_cast<uint8_t>(global_bg & 0x0Fu);

  for (int cy = 0; cy < kRows; ++cy) {
    for (int cx = 0; cx < kCols; ++cx) {
      std::array<uint16_t, 16> hist{};
      for (int py = 0; py < 8; ++py) {
        for (int px = 0; px < 8; ++px) {
          ++hist[idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 8 + px))]];
        }
      }
      uint8_t bg_c = 0u;
      for (uint8_t i = 1; i < 16; ++i) {
        if (hist[i] > hist[bg_c]) bg_c = i;
      }
      uint8_t fg_c = (bg_c == 0u) ? 15u : 0u;
      uint16_t fg_cnt = 0u;
      for (uint8_t i = 0; i < 16; ++i) {
        if (i != bg_c && hist[i] > fg_cnt) {
          fg_cnt = hist[i];
          fg_c = i;
        }
      }
      (*out)[6u + bmp_bytes + static_cast<std::size_t>(cy * kCols + cx)] =
          static_cast<uint8_t>((fg_c << 4) | (bg_c & 0x0Fu));
      if (fg_cnt == 0u) {
        continue;
      }
      for (int py = 0; py < 8; ++py) {
        uint8_t byte_val = 0u;
        for (int px = 0; px < 8; ++px) {
          const uint8_t orig =
              idx_img[static_cast<std::size_t>((cy * 8 + py) * kW + (cx * 8 + px))];
          const double d_fg = lab_dist2(kVdcLab[orig], kVdcLab[fg_c]);
          const double d_bg = lab_dist2(kVdcLab[orig], kVdcLab[bg_c]);
          byte_val = static_cast<uint8_t>((byte_val << 1) | ((d_fg < d_bg) ? 1u : 0u));
        }
        (*out)[6u + static_cast<std::size_t>((cy * 8 + py) * kCols + cx)] = byte_val;
      }
    }
  }
  return true;
}

std::string RetroNetProxy::simplify_feed_to_retro_html(
    std::string_view payload, std::string_view content_type,
    const ParsedProxyUrl &base_url) {
  auto strip_tags_and_ctrl = [](std::string_view raw) -> std::string {
    std::string out;
    bool in_script = false;
    std::size_t i = 0;
    while (i < raw.size() && out.size() < 160u) {
      if (raw[i] == '<') {
        if (i + 9 <= raw.size() && raw.substr(i, 9) == "<![CDATA[") {
          i += 9;
          continue;
        }
        const std::size_t gt = raw.find('>', i);
        if (gt == std::string_view::npos) break;
        const std::string tag_l = to_lower_ascii(raw.substr(i + 1, gt - i - 1));
        if (tag_l.rfind("script", 0) == 0 || tag_l.rfind("style", 0) == 0) {
          in_script = true;
        } else if (tag_l.rfind("/script", 0) == 0 || tag_l.rfind("/style", 0) == 0) {
          in_script = false;
        }
        i = gt + 1;
        continue;
      }
      if (raw[i] == ']' && i + 3 <= raw.size() && raw.substr(i, 3) == "]]>") {
        i += 3;
        continue;
      }
      if (!in_script) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c >= 0x20u && c <= 0x7Eu) {
          out.push_back(static_cast<char>(c));
        } else if (c == '\t' || c == '\n' || c == '\r') {
          if (!out.empty() && out.back() != ' ') out.push_back(' ');
        }
      }
      ++i;
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return transliterate_utf8_to_ascii(decode_html_entities(out));
  };

  auto extract_xml_tag = [&](std::string_view block,
                             std::string_view tag) -> std::string {
    const std::string low = to_lower_ascii(block);
    const std::string open = "<" + std::string(tag);
    std::size_t p = low.find(open);
    while (p != std::string::npos) {
      const std::size_t after = p + open.size();
      if (after < low.size() &&
          (low[after] == '>' || low[after] == ' ' || low[after] == '\t' ||
           low[after] == '\r' || low[after] == '\n')) {
        const std::size_t gt = block.find('>', after);
        if (gt == std::string_view::npos) return {};
        if (tag == "link" && gt > after && block[gt - 1] == '/') {
          const std::string attrs = std::string(block.substr(after, gt - after));
          const std::string attrs_l = to_lower_ascii(attrs);
          const std::size_t hp = attrs_l.find("href=");
          if (hp != std::string::npos && hp + 6 < attrs.size()) {
            const char q = attrs[hp + 5];
            if (q == '"' || q == '\'') {
              const std::size_t qe = attrs.find(q, hp + 6);
              if (qe != std::string::npos) {
                return attrs.substr(hp + 6, qe - (hp + 6));
              }
            }
          }
        }
        const std::string close = "</" + std::string(tag) + ">";
        const std::size_t cp = low.find(close, gt + 1);
        if (cp == std::string::npos) return {};
        return std::string(block.substr(gt + 1, cp - (gt + 1)));
      }
      p = low.find(open, after);
    }
    return {};
  };

  auto is_safe_http_url = [](std::string_view u) -> bool {
    if (u.empty() || u.size() > 256u) return false;
    for (char c : u) {
      const unsigned char uc = static_cast<unsigned char>(c);
      if (uc < 0x21u || uc >= 0x7Fu || c == '"' || c == '\'' || c == '<' || c == '>') {
        return false;
      }
    }
    const std::string l = to_lower_ascii(u);
    return l.rfind("http://", 0) == 0 || l.rfind("https://", 0) == 0;
  };

  std::string feed_title = strip_tags_and_ctrl(extract_xml_tag(payload, "title"));
  if (feed_title.empty()) {
    feed_title = base_url.host + " Feed";
  }

  std::string html = "<html><head><title>" + escape_html_ascii(feed_title) +
                     "</title></head><body><h1>" + escape_html_ascii(feed_title) +
                     "</h1>";

  std::size_t count = 0;
  const std::string low = to_lower_ascii(payload);
  const std::string ct_l = to_lower_ascii(content_type);
  const bool is_atom = (low.find("<entry") != std::string::npos);
  const std::string item_open = is_atom ? "<entry" : "<item";
  const std::string item_close = is_atom ? "</entry>" : "</item>";

  if (ct_l.find("xml") != std::string::npos ||
      ct_l.find("rss") != std::string::npos ||
      ct_l.find("atom") != std::string::npos ||
      low.find("<item") != std::string::npos ||
      low.find("<entry") != std::string::npos) {
    std::size_t pos = 0;
    while (count < kMaxFeedItems && (pos = low.find(item_open, pos)) != std::string::npos) {
      const std::size_t end = low.find(item_close, pos);
      if (end == std::string::npos) break;
      const std::string_view blk = payload.substr(pos, end - pos + item_close.size());
      pos = end + item_close.size();
      const std::string ititle = strip_tags_and_ctrl(extract_xml_tag(blk, "title"));
      const std::string raw_link = strip_tags_and_ctrl(extract_xml_tag(blk, "link"));
      const std::string resolved =
          raw_link.empty() ? std::string{} : resolve_relative_url(base_url, raw_link);
      if (ititle.empty() && resolved.empty()) continue;
      html += "<p>";
      if (!resolved.empty() && is_safe_http_url(resolved)) {
        html += "<a href=\"" + escape_html_ascii(resolved) + "\">" +
                escape_html_ascii(ititle.empty() ? resolved : ititle) + "</a>";
      } else {
        html += escape_html_ascii(ititle);
      }
      html += "</p>";
      ++count;
    }
  }
  if (count == 0) {
    html += "<p>No feed items found.</p>";
  }
  html += "</body></html>";
  if (html.size() > kMaxOutputHtmlBytes) {
    html.resize(kMaxOutputHtmlBytes);
  }
  return html;
}

std::string RetroNetProxy::build_error_page(int status_code,
                                             std::string_view title,
                                             std::string_view message,
                                             std::string_view back_url) {
  std::string body = "<html><head><title>";
  body += escape_html_ascii(title);
  body += "</title></head><body><h1>";
  body += escape_html_ascii(title);
  body += "</h1><p>";
  body += escape_html_ascii(message);
  body += "</p>";
  if (!back_url.empty()) {
    body += "<p><a href=\"";
    body += escape_html_ascii(back_url);
    body += "\">Return to ";
    body += escape_html_ascii(back_url);
    body += "</a></p>";
  }
  body += "</body></html>";
  const char *st_text = "Error";
  switch (status_code) {
    case 400: st_text = "Bad Request"; break;
    case 403: st_text = "Forbidden"; break;
    case 404: st_text = "Not Found"; break;
    case 502: st_text = "Bad Gateway"; break;
    case 503: st_text = "Service Unavailable"; break;
    default: break;
  }
  return build_http_response(status_code, st_text, body, false);
}

RetroFetchResponse RetroNetProxy::fetch_upstream_curl(const RetroFetchRequest &req) {
  RetroFetchResponse out;
#if !C64ERMU_RETRO_PROXY_HAS_CURL
  (void)req;
  out.ok = false;
  out.error = "Host HTTP/HTTPS client unavailable in this build";
  return out;
#else
  if (g_offline) {
    out.ok = false;
    out.error = "Offline mode active";
    return out;
  }
  CURL *curl = curl_easy_init();
  if (!curl) {
    out.ok = false;
    out.error = "Failed to initialize HTTP client";
    return out;
  }

  CurlBodyCapture body_cap{&out.body, req.max_bytes, false};
  CurlHeaderCapture hdr_cap{};
  curl_slist *resolve_list = nullptr;
  char err_buf[CURL_ERROR_SIZE] = {};

  curl_easy_setopt(curl, CURLOPT_URL, req.url.c_str());
  curl_easy_setopt(curl, CURLOPT_USERAGENT, req.user_agent.c_str());
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, err_buf);
  // Manual redirect loop: NEVER let libcurl auto-follow unvalidated redirects!
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  // CURLOPT_PROTOCOLS_STR is an enum constant (added in libcurl 7.85.0), NOT a macro.
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x075500
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#endif
  if (c64ermu::networking::http::Client::is_effective_insecure_ssl(false)) {
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
  } else {
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    // Apply OS system + enterprise/MDM TLS-inspection root CAs strictly in RAM
    // (CURLOPT_CAINFO_BLOB, zero temp files, SBP-062a compliant).
    (void)c64ermu::networking::http::Client::apply_tls_ca_to_curl(curl, false);
  }
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, static_cast<long>(req.connect_timeout_sec));
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(req.total_timeout_sec));
  // Empty string instructs libcurl to advertise ONLY encodings compiled into
  // this build (identity when CURL_ZLIB=OFF, gzip/deflate when enabled).
  curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
  curl_slist *req_headers = nullptr;
  if (req.mobile_headers) {
    req_headers = curl_slist_append(
        req_headers,
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/png,image/jpeg,*/*;q=0.8");
    req_headers = curl_slist_append(req_headers, "Sec-CH-UA-Mobile: ?1");
    req_headers = curl_slist_append(req_headers, "Viewport-Width: 390");
    req_headers = curl_slist_append(req_headers, "Accept-Language: en-US,en;q=0.9");
  } else {
    req_headers = curl_slist_append(
        req_headers,
        "Accept: text/html, application/xhtml+xml, image/png, image/jpeg, image/webp, image/gif, image/bmp, image/svg+xml;q=0.8, text/plain;q=0.5");
  }
  if (!req.cookie.empty() &&
      req.cookie.size() <= RetroNetProxy::kMaxCookieHeaderBytes &&
      !contains_ctl_or_crlf(req.cookie)) {
    const std::string cookie_line = "Cookie: " + req.cookie;
    req_headers = curl_slist_append(req_headers, cookie_line.c_str());
  }
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, req_headers);
  if (req.head_only) {
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
  }
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, retro_curl_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body_cap);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, retro_curl_header_cb);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hdr_cap);

  // Honor explicit corporate proxy when configured (non-Competition).
  const char *env_proxy = std::getenv("C64ERMU_PROXY");
  if (env_proxy && *env_proxy) {
    curl_easy_setopt(curl, CURLOPT_PROXY, env_proxy);
  }
  const bool has_http_proxy =
      (env_proxy && *env_proxy) ||
      (std::getenv("HTTPS_PROXY") && *std::getenv("HTTPS_PROXY")) ||
      (std::getenv("https_proxy") && *std::getenv("https_proxy")) ||
      (std::getenv("HTTP_PROXY") && *std::getenv("HTTP_PROXY")) ||
      (std::getenv("http_proxy") && *std::getenv("http_proxy"));

  // Pin resolved IP to eliminate DNS rebinding TOCTOU between validation and connect
  // (when connecting directly without an explicit corporate proxy).
  if (!has_http_proxy && !req.pinned_ip.empty() && !req.host.empty()) {
    std::string ip_part = req.pinned_ip;
    if (ip_part.find(':') != std::string::npos && ip_part.front() != '[') {
      ip_part = "[" + ip_part + "]";
    }
    const std::string resolve_entry =
        req.host + ":" + std::to_string(req.port) + ":" + ip_part;
    resolve_list = curl_slist_append(resolve_list, resolve_entry.c_str());
    curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve_list);
  }

  const CURLcode rc = curl_easy_perform(curl);
  long http_code = 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

  if (resolve_list) {
    curl_slist_free_all(resolve_list);
  }
  if (req_headers) {
    curl_slist_free_all(req_headers);
  }
  curl_easy_cleanup(curl);

  out.status_code = http_code;
  out.content_type = hdr_cap.content_type;
  out.location = hdr_cap.location;
  out.set_cookies = std::move(hdr_cap.set_cookies);
  if (rc == CURLE_OK || (rc == CURLE_WRITE_ERROR && body_cap.truncated && !out.body.empty())) {
    out.ok = true;
  } else {
    out.ok = false;
    INFO_MAIN_LOG("RetroNetProxy: curl fetch failed for %s: %s (%s)\n",
                  req.url.c_str(), curl_easy_strerror(rc),
                  err_buf[0] ? err_buf : "no detail");
    if (rc == CURLE_PEER_FAILED_VERIFICATION || rc == CURLE_SSL_CACERT_BADFILE ||
        rc == CURLE_SSL_CONNECT_ERROR) {
      out.error = "TLS certificate verification failed (untrusted CA or hostname mismatch)";
    } else if (rc == CURLE_OPERATION_TIMEDOUT) {
      out.error = "Upstream request timed out";
    } else {
      out.error = std::string("Upstream fetch failed: ") + curl_easy_strerror(rc);
    }
  }
  return out;
#endif
}

RetroFetchResponse RetroNetProxy::perform_validated_fetch(
    const std::string &initial_url, const std::string &user_agent,
    bool head_only, std::size_t max_bytes, const DestinationPolicy &policy,
    bool restrict_c64ermu_only, ParsedProxyUrl *final_url,
    int *out_error_status, std::string *out_error_message,
    const std::string &cookie_header, bool mobile_headers) const {
  FetchFn fetcher;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    fetcher = custom_fetcher_;
  }
  const bool use_custom = static_cast<bool>(fetcher);

  std::string current_url = initial_url;
  std::string initial_host;
  std::vector<std::string> collected_cookies;
  for (std::size_t hop = 0; hop <= kMaxRedirects; ++hop) {
    if (g_offline) {
      if (out_error_status) *out_error_status = 503;
      if (out_error_message) *out_error_message = "Offline mode active";
      return {};
    }

    ParsedProxyUrl parsed;
    std::string reason;
    if (!validate_target_url(current_url, policy, restrict_c64ermu_only, &parsed, &reason)) {
      if (out_error_status) *out_error_status = 403;
      if (out_error_message) *out_error_message = reason;
      return {};
    }
    if (hop == 0) {
      initial_host = to_lower_ascii(parsed.host);
    }

    std::string pinned_ip;
    if (!use_custom) {
#if !C64ERMU_RETRO_PROXY_NO_DNS
      if (!resolve_and_validate_host(parsed.host, parsed.port, policy, &pinned_ip, &reason)) {
        if (out_error_status) *out_error_status = 403;
        if (out_error_message) *out_error_message = reason;
        return {};
      }
#else
      if (out_error_status) *out_error_status = 503;
      if (out_error_message) *out_error_message = "Host DNS unavailable on this platform";
      return {};
#endif
    }

    RetroFetchRequest req;
    req.url = current_url;
    req.host = parsed.host;
    req.port = parsed.port;
    req.pinned_ip = pinned_ip;
    req.user_agent = user_agent;
    req.mobile_headers = mobile_headers;
    // Never leak Cookie header across origins on HTTP 3xx redirects.
    if (!cookie_header.empty() &&
        cookie_header.size() <= kMaxCookieHeaderBytes &&
        !contains_ctl_or_crlf(cookie_header) &&
        to_lower_ascii(parsed.host) == initial_host) {
      req.cookie = cookie_header;
    }
    req.head_only = head_only;
    req.max_bytes = max_bytes;

    RetroFetchResponse resp = use_custom ? fetcher(req) : fetch_upstream_curl(req);
    if (!resp.ok) {
      if (out_error_status) *out_error_status = 502;
      if (out_error_message) *out_error_message = resp.error.empty() ? "Upstream connection failed" : resp.error;
      return {};
    }

    if (to_lower_ascii(parsed.host) == initial_host) {
      for (const std::string &sc : resp.set_cookies) {
        if (collected_cookies.size() >= kMaxSetCookies) {
          break;
        }
        if (!sc.empty() && sc.size() <= 256 && !contains_ctl_or_crlf(sc)) {
          collected_cookies.push_back(sc);
        }
      }
    }

    // Handle 3xx redirects manually, re-validating EVERY hop!
    if ((resp.status_code == 301 || resp.status_code == 302 ||
         resp.status_code == 303 || resp.status_code == 307 ||
         resp.status_code == 308) && !resp.location.empty()) {
      if (hop == kMaxRedirects) {
        if (out_error_status) *out_error_status = 502;
        if (out_error_message) *out_error_message = "Too many HTTP redirects";
        return {};
      }
      const std::string next_url = resolve_relative_url(parsed, resp.location);
      if (next_url.empty()) {
        if (out_error_status) *out_error_status = 403;
        if (out_error_message) *out_error_message = "Blocked redirect target";
        return {};
      }
      current_url = next_url;
      continue;
    }

    resp.set_cookies = std::move(collected_cookies);
    if (final_url) {
      *final_url = parsed;
    }
    return resp;
  }

  if (out_error_status) *out_error_status = 502;
  if (out_error_message) *out_error_message = "Too many HTTP redirects";
  return {};
}

// ===========================================================================
// Main Request Handler
// ===========================================================================

std::string RetroNetProxy::handle_http_request_sync(
    std::string_view raw_request, uint32_t dst_ip,
    const DestinationPolicy &policy) {
  (void)dst_ip;
  if (g_offline) {
    return build_error_page(503, "Offline Mode",
                            "Networking is disabled (--offline or enableNetworking=false).");
  }

  const RetroProxyConfig cfg = config();
#if C64ERMU_APPLE_STORE_RESTRICTED_WEB
  const bool restrict_only = true;
#else
  const bool restrict_only = cfg.restrict_to_c64ermu_only;
#endif

  GuestHttpRequest guest_req;
  std::string parse_err;
  if (!parse_guest_http_request(raw_request, &guest_req, &parse_err)) {
    return build_error_page(400, "Bad Request", parse_err);
  }

  if (restrict_only && !is_c64ermu_allowed_host(guest_req.host)) {
    return build_error_page(
        403, "Restricted Mode (App Store)",
        "This Apple App Store build restricts web browsing to c64ermu.com "
        "to preserve the 4+ Age Rating. Arbitrary URL browsing is disabled.",
        "http://c64ermu.com/");
  }

  // Handle internal /__c64js/<16-hex> interactive Tier-2 JS click event route
  static constexpr std::string_view kJsPrefix = "/__c64js/";
  if (guest_req.target.rfind(kJsPrefix, 0) == 0) {
    const std::string token = guest_req.target.substr(kJsPrefix.size());
    if (token.size() != 16) {
      return build_error_page(404, "Action Not Found", "Invalid script action token.");
    }
    const auto entry = lookup_js_token(token);
    if (!entry.has_value()) {
      return build_error_page(404, "Action Not Found",
                              "Script action expired or unknown.");
    }
    auto js_fetch = [&](const std::string &raw_u, std::string *out_body,
                        long *out_status) -> bool {
      const std::string resolved = resolve_relative_url(entry->base_url, raw_u);
      if (resolved.empty()) return false;
      ParsedProxyUrl f_url;
      int f_err = 0;
      std::string f_msg;
      RetroFetchResponse fr = perform_validated_fetch(
          resolved, entry->upstream_ua, false, 65536, policy, restrict_only,
          &f_url, &f_err, &f_msg, {}, entry->mobile_headers);
      if (!fr.ok) return false;
      if (out_body) *out_body = std::move(fr.body);
      if (out_status) *out_status = fr.status_code;
      return true;
    };
    const RetroJsResult js_res = RetroJsEngine::run_document(
        entry->page_html, entry->upstream_ua, js_fetch, RetroJsLimits{},
        entry->handler_id);
    std::unordered_map<int, std::string> next_links;
    for (const auto &ev : js_res.event_handlers) {
      JsTokenEntry nxt = *entry;
      nxt.handler_id = ev.handler_id;
      const std::string ntok = register_js_token(std::move(nxt));
      next_links[ev.handler_id] = "http://" + entry->guest_host + "/__c64js/" + ntok;
    }
    const std::string simplified = simplify_html(
        js_res.html, entry->base_url, entry->guest_host, entry->rich_inline,
        entry->extra_css, entry->viewport_px, true, false, &next_links);
    return build_http_response(200, "OK", simplified, guest_req.method == "HEAD",
                               entry->base_url.scheme);
  }

  // Handle internal /__c64img/<16-hex> image viewer route (strict token lookup!)
  static constexpr std::string_view kImgPrefix = "/__c64img/";
  if (guest_req.target.rfind(kImgPrefix, 0) == 0) {
    const std::string token = guest_req.target.substr(kImgPrefix.size());
    if (token.size() != 16) {
      return build_error_page(404, "Image Not Found", "Invalid image token.");
    }
    const auto entry = lookup_image_token(token);
    if (!entry.has_value()) {
      return build_error_page(404, "Image Not Found",
                              "Image token expired or unknown.");
    }
    if (!cfg.images_enabled || cfg.image_mode == RetroImageMode::kOff) {
      return build_error_page(200, entry->alt_text,
                              "Retro image rendering is currently disabled.",
                              entry->back_url);
    }
    ParsedProxyUrl img_final_url;
    int err_status = 502;
    std::string err_msg;
    const RetroFetchResponse img_resp = perform_validated_fetch(
        entry->image_url, guest_req.user_agent, false, kMaxImageFetchBytes,
        policy, restrict_only, &img_final_url, &err_status, &err_msg);
    if (!img_resp.ok) {
      return build_error_page(err_status, "Image Fetch Blocked", err_msg,
                              entry->back_url);
    }
    DecodedRetroImage decoded;
    std::string dec_err;
    if (!decode_image_to_rgba(
            reinterpret_cast<const uint8_t *>(img_resp.body.data()),
            img_resp.body.size(), img_resp.content_type, &decoded, &dec_err)) {
      return build_error_page(502, "Unsupported Image", dec_err, entry->back_url);
    }
    return build_negotiated_image_response(
        decoded, guest_req.accept, cfg.image_mode, effective_image_width_cols(),
        entry->alt_text, entry->back_url, guest_req.method == "HEAD",
        img_final_url.scheme);
  }

  std::string upstream_ua;
  bool mobile_headers = false;
  int viewport_px = 390;
  resolve_upstream_ua_profile(cfg, guest_req, &upstream_ua, &mobile_headers,
                              &viewport_px);

  // Build upstream URL: try HTTPS first when https_upgrade is enabled
  const std::string primary_scheme = cfg.https_upgrade ? "https" : "http";
  const std::string primary_url = primary_scheme + "://" + guest_req.host + guest_req.target;

  ParsedProxyUrl final_url;
  int err_status = 502;
  std::string err_msg;
  RetroFetchResponse resp = perform_validated_fetch(
      primary_url, upstream_ua, guest_req.method == "HEAD",
      kMaxHtmlFetchBytes, policy, restrict_only, &final_url, &err_status, &err_msg,
      guest_req.cookie, mobile_headers);

  // Fallback to plain HTTP only on network/TLS failure (never on 403 policy deny!)
  if (!resp.ok && cfg.https_upgrade && err_status != 403 && !g_offline) {
    const std::string http_fallback = "http://" + guest_req.host + guest_req.target;
    resp = perform_validated_fetch(
        http_fallback, upstream_ua, guest_req.method == "HEAD",
        kMaxHtmlFetchBytes, policy, restrict_only, &final_url, &err_status, &err_msg,
        guest_req.cookie, mobile_headers);
  }

  if (!resp.ok) {
    return build_error_page(err_status,
                            err_status == 403 ? "Access Restricted" : "Fetch Error",
                            err_msg,
                            restrict_only ? "http://c64ermu.com/" : std::string_view{});
  }

  // Standard <link rel="alternate" media="tty" href="..."> same-origin discovery
  // (e.g. c64ermu.com serving a dedicated Contiki-optimized page at /retro)
  const std::string ct_lower = to_lower_ascii(resp.content_type);
  if (guest_req.method != "HEAD" &&
      (ct_lower.empty() || ct_lower.find("html") != std::string::npos)) {
    if (const auto alt_url = detect_tty_alternate_url(resp.body, final_url)) {
      ParsedProxyUrl alt_final;
      int alt_err = 0;
      std::string alt_msg;
      RetroFetchResponse alt_resp = perform_validated_fetch(
          *alt_url, guest_req.user_agent, false, kMaxHtmlFetchBytes,
          policy, restrict_only, &alt_final, &alt_err, &alt_msg,
          guest_req.cookie);
      if (alt_resp.ok && alt_resp.status_code >= 200 && alt_resp.status_code < 400) {
        resp = std::move(alt_resp);
        final_url = std::move(alt_final);
      }
    }
  }

  // Never serve binary executables or .prg payloads as raw downloads to guest
  const std::string final_ct = to_lower_ascii(resp.content_type);
  if (!final_ct.empty() &&
      final_ct.find("text/") == std::string::npos &&
      final_ct.find("html") == std::string::npos &&
      final_ct.find("xml") == std::string::npos &&
      final_ct.find("json") == std::string::npos) {
    if (final_ct.find("image/") != std::string::npos &&
        cfg.image_mode != RetroImageMode::kOff) {
      DecodedRetroImage decoded;
      std::string dec_err;
      if (decode_image_to_rgba(
              reinterpret_cast<const uint8_t *>(resp.body.data()),
              resp.body.size(), resp.content_type, &decoded, &dec_err)) {
        return build_negotiated_image_response(
            decoded, guest_req.accept, cfg.image_mode, effective_image_width_cols(),
            guest_req.target, "http://" + guest_req.host + "/",
            guest_req.method == "HEAD", final_url.scheme);
      }
    }
    return build_error_page(
        403, "Unsupported Content Type",
        "Retro Net Proxy delivers text/HTML and converted retro images only.");
  }

  std::string set_cookie_hdrs;
  std::size_t sc_emitted = 0;
  for (const std::string &sc : resp.set_cookies) {
    if (sc_emitted >= kMaxSetCookies) {
      break;
    }
    if (!sc.empty() && sc.size() <= 256 && !contains_ctl_or_crlf(sc)) {
      set_cookie_hdrs += "Set-Cookie: " + sc + "\r\n";
      ++sc_emitted;
    }
  }

  if (final_ct.find("rss+xml") != std::string::npos ||
      final_ct.find("atom+xml") != std::string::npos ||
      (final_ct.find("xml") != std::string::npos &&
       (resp.body.find("<rss") != std::string::npos ||
        resp.body.find("<feed") != std::string::npos ||
        resp.body.find("<item") != std::string::npos ||
        resp.body.find("<entry") != std::string::npos))) {
    const std::string feed_html =
        simplify_feed_to_retro_html(resp.body, final_ct, final_url);
    return build_http_response(200, "OK", feed_html, guest_req.method == "HEAD",
                               final_url.scheme, set_cookie_hdrs);
  }

  if (final_ct.find("text/plain") != std::string::npos ||
      final_ct.find("json") != std::string::npos) {
    const std::string ascii = transliterate_utf8_to_ascii(
        std::string_view(resp.body).substr(0, kMaxOutputHtmlBytes - 256));
    std::string html = "<html><head><title>" + escape_html_ascii(guest_req.host) +
                       "</title></head><body>";
    for (char c : ascii) {
      if (c == '\n') html += "<br>";
      else if (c == '<') html += "&lt;";
      else if (c == '>') html += "&gt;";
      else if (c == '&') html += "&amp;";
      else if (static_cast<unsigned char>(c) >= 0x20u && static_cast<unsigned char>(c) < 0x7Fu) {
        html.push_back(c);
      }
    }
    html += "</body></html>";
    return build_http_response(200, "OK", html, guest_req.method == "HEAD",
                               final_url.scheme, set_cookie_hdrs);
  }

  const bool rich_inline =
      to_lower_ascii(guest_req.user_agent).find("breadsurf") != std::string::npos;

  // Fetch bounded external <link rel="stylesheet"> CSS sheets (policy-checked).
  std::string extra_css;
  if (cfg.emulate_unsupported_tags && cfg.fetch_external_css &&
      guest_req.method != "HEAD") {
    const std::vector<std::string> css_urls =
        extract_external_stylesheet_urls(resp.body, final_url);
    for (const std::string &css_url : css_urls) {
      if (extra_css.size() >= kMaxCssBytes) break;
      ParsedProxyUrl css_final;
      int css_err = 0;
      std::string css_msg;
      RetroFetchResponse css_resp = perform_validated_fetch(
          css_url, upstream_ua, false, kMaxExternalCssFetchBytes, policy,
          restrict_only, &css_final, &css_err, &css_msg, {}, mobile_headers);
      if (css_resp.ok && css_resp.status_code >= 200 && css_resp.status_code < 400) {
        const std::string css_ct = to_lower_ascii(css_resp.content_type);
        if (css_ct.empty() || css_ct.find("css") != std::string::npos ||
            css_ct.find("text/plain") != std::string::npos) {
          const std::size_t room = kMaxCssBytes - extra_css.size();
          extra_css.append(css_resp.body.data(),
                           std::min<std::size_t>(css_resp.body.size(), room));
          extra_css.push_back('\n');
        }
      }
    }
  }

  const bool hw_has_js = guest_req.x_bs_hw.find("js") != std::string::npos;
  const bool hw_has_css_or_js =
      hw_has_js || guest_req.x_bs_hw.find("css") != std::string::npos;

  // Stage B (Tier 2): Execute clean-room sandboxed JS + DOM-Lite when enabled
  // and the guest did not claim real-hardware JS execution in kHardware mode.
  std::string html_to_simplify = resp.body;
  bool js_executed = false;
  std::unordered_map<int, std::string> js_handler_links;
  const bool run_proxy_js =
      cfg.emulate_unsupported_tags && guest_req.method != "HEAD" &&
      (cfg.js_mode == RetroJsMode::kLite ||
       (cfg.js_mode == RetroJsMode::kHardware && !hw_has_js));
  if (run_proxy_js) {
    const std::string lower_body = to_lower_ascii(resp.body);
    if (lower_body.find("<script") != std::string::npos ||
        lower_body.find("onclick") != std::string::npos) {
      auto js_fetch = [&](const std::string &raw_u, std::string *out_body,
                          long *out_status) -> bool {
        const std::string resolved = resolve_relative_url(final_url, raw_u);
        if (resolved.empty()) return false;
        ParsedProxyUrl f_url;
        int f_err = 0;
        std::string f_msg;
        RetroFetchResponse fr = perform_validated_fetch(
            resolved, upstream_ua, false, 65536, policy, restrict_only,
            &f_url, &f_err, &f_msg, {}, mobile_headers);
        if (!fr.ok) return false;
        if (out_body) *out_body = std::move(fr.body);
        if (out_status) *out_status = fr.status_code;
        return true;
      };
      const RetroJsResult js_res = RetroJsEngine::run_document(
          resp.body, upstream_ua, js_fetch, RetroJsLimits{}, -1);
      if (js_res.scripts_found || !js_res.event_handlers.empty()) {
        html_to_simplify = js_res.html;
        js_executed = js_res.scripts_found;
        for (const auto &ev : js_res.event_handlers) {
          JsTokenEntry entry;
          entry.page_html = resp.body;
          entry.base_url = final_url;
          entry.guest_host = guest_req.host;
          entry.upstream_ua = upstream_ua;
          entry.mobile_headers = mobile_headers;
          entry.viewport_px = viewport_px;
          entry.extra_css = extra_css;
          entry.rich_inline = rich_inline;
          entry.handler_id = ev.handler_id;
          const std::string tok = register_js_token(std::move(entry));
          js_handler_links[ev.handler_id] =
              "http://" + guest_req.host + "/__c64js/" + tok;
        }
        // Validate any JS location.href redirect against DestinationPolicy!
        if (!js_res.redirect_url.empty()) {
          const std::string redir_abs =
              resolve_relative_url(final_url, js_res.redirect_url);
          ParsedProxyUrl redir_parsed;
          if (!redir_abs.empty() &&
              validate_target_url(redir_abs, policy, restrict_only, &redir_parsed, nullptr)) {
            std::string link_href = redir_abs;
            if (to_lower_ascii(link_href).rfind("https://", 0) == 0) {
              link_href = "http://" + link_href.substr(8);
            }
            html_to_simplify += "<p><a href=\"" + escape_html_ascii(link_href) +
                                "\">[JS Redirect]</a></p>";
          }
        }
      }
    }
  }

  const bool hw_pass =
      cfg.js_mode == RetroJsMode::kHardware && hw_has_css_or_js;
  const std::string simplified = simplify_html(
      html_to_simplify, final_url, guest_req.host, rich_inline, extra_css,
      viewport_px, js_executed, hw_pass,
      js_handler_links.empty() ? nullptr : &js_handler_links);
  std::string extra_resp_hdrs = set_cookie_hdrs;
  if (hw_pass) {
    extra_resp_hdrs += "X-BS-HW-Mode: hw\r\n";
  }
  const int code = (resp.status_code >= 200 && resp.status_code < 600)
                       ? static_cast<int>(resp.status_code)
                       : 200;
  return build_http_response(code, code == 200 ? "OK" : "Status",
                             simplified, guest_req.method == "HEAD",
                             final_url.scheme, extra_resp_hdrs);
}

std::shared_ptr<RetroNetProxy::AsyncJob> RetroNetProxy::start_async_request(
    std::string raw_request, uint32_t dst_ip, const DestinationPolicy &policy) {
  auto job = std::make_shared<AsyncJob>();
  if (g_offline) {
    job->response = build_error_page(503, "Offline Mode",
                                     "Networking is disabled.");
    job->done.store(true, std::memory_order_release);
    return job;
  }
  const std::size_t current = active_fetches_->fetch_add(1, std::memory_order_acq_rel);
  if (current >= kMaxConcurrentFetches) {
    active_fetches_->fetch_sub(1, std::memory_order_acq_rel);
    job->response = build_error_page(503, "Proxy Busy",
                                     "Too many concurrent retro web requests.");
    job->done.store(true, std::memory_order_release);
    return job;
  }

  auto counter = active_fetches_;
  std::thread([this, job, counter, req = std::move(raw_request), dst_ip, policy]() {
    job->response = handle_http_request_sync(req, dst_ip, policy);
    job->done.store(true, std::memory_order_release);
    counter->fetch_sub(1, std::memory_order_acq_rel);
  }).detach();
  return job;
}

} // namespace umnet
