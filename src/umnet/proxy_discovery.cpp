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
 * @file proxy_discovery.cpp
 * @brief Clean-room BSRP1 UDP auto-discovery codec and client scanner.
 */

#include "umnet/proxy_discovery.hpp"

#if !defined(__EMSCRIPTEN__)
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
#include <sstream>

namespace umnet {

namespace {

bool is_printable_ascii_only(std::string_view sv) {
  for (unsigned char c : sv) {
    if (c < 0x20u || c > 0x7Eu) {
      return false;
    }
  }
  return true;
}

bool is_hex_token(std::string_view sv) {
  if (sv.empty() || sv.size() > 16u) {
    return false;
  }
  for (unsigned char c : sv) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                    (c >= 'A' && c <= 'F');
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool parse_u16_strict(std::string_view sv, uint16_t *out) {
  if (sv.empty() || sv.size() > 5u) {
    return false;
  }
  uint32_t v = 0u;
  for (unsigned char c : sv) {
    if (c < '0' || c > '9') {
      return false;
    }
    v = v * 10u + static_cast<uint32_t>(c - '0');
  }
  if (v > 65535u) {
    return false;
  }
  if (out) {
    *out = static_cast<uint16_t>(v);
  }
  return true;
}

std::string sanitize_label(std::string_view raw, std::size_t max_len) {
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  for (unsigned char c : raw) {
    if (out.size() >= max_len) {
      break;
    }
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (ok) {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string sanitize_caps(std::string_view raw) {
  std::string out;
  out.reserve(std::min<std::size_t>(raw.size(), 48u));
  for (unsigned char c : raw) {
    if (out.size() >= 48u) {
      break;
    }
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ',';
    if (ok) {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

#if !defined(__EMSCRIPTEN__) && defined(_WIN32)
bool ensure_winsock_ready() {
  static std::once_flag s_once;
  static bool s_ok = false;
  std::call_once(s_once, []() {
    WSADATA wsa{};
    s_ok = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  });
  return s_ok;
}
#endif

} // namespace

bool DiscoveryRateLimiter::allow(uint64_t now_ms) {
  if (window_start_ms_ == 0u || now_ms < window_start_ms_ ||
      (now_ms - window_start_ms_) >= 1000u) {
    window_start_ms_ = now_ms;
    count_in_window_ = 0;
  }
  if (count_in_window_ >= kMaxDiscoveryRepliesPerSec) {
    return false;
  }
  ++count_in_window_;
  return true;
}

bool parse_discovery_probe(std::string_view raw, std::string *out_nonce) {
  if (out_nonce) {
    out_nonce->clear();
  }
  if (raw.size() < 6u || raw.size() > kMaxDiscoveryProbeBytes) {
    return false;
  }
  if (!is_printable_ascii_only(raw)) {
    return false;
  }
  if (raw.substr(0, 6) != "BSRP1?") {
    return false;
  }
  if (raw.size() == 6u) {
    return true;
  }
  if (raw[6] != ' ') {
    return false;
  }
  const std::string_view tail = raw.substr(7);
  if (!is_hex_token(tail)) {
    return false;
  }
  if (out_nonce) {
    *out_nonce = std::string(tail);
  }
  return true;
}

std::string format_discovery_reply(const DiscoveryAnnouncement &ann,
                                   std::string_view nonce) {
  std::string caps;
  auto add_cap = [&](const char *c) {
    if (!caps.empty()) {
      caps.push_back(',');
    }
    caps += c;
  };
  if (ann.https_upgrade) add_cap("https");
  if (ann.js_lite) add_cap("js");
  if (ann.cnp_port > 0u) add_cap("cnp");
  if (ann.images_enabled) add_cap("img");
  if (caps.empty()) caps = "http";

  std::string safe_name = sanitize_label(ann.name, 32u);
  if (safe_name.empty()) {
    safe_name = "Retro-Net-Proxy";
  }

  std::ostringstream oss;
  oss << "BSRP1! v=1 http=" << ann.http_port
      << " cnp=" << ann.cnp_port
      << " caps=" << caps
      << " name=" << safe_name;
  if (is_hex_token(nonce)) {
    oss << " nonce=" << nonce;
  }
  std::string res = oss.str();
  if (res.size() > kMaxDiscoveryReplyBytes) {
    res.resize(kMaxDiscoveryReplyBytes);
  }
  return res;
}

bool parse_discovery_reply(std::string_view raw,
                           Ipv4Address sender_ip,
                           std::string_view expected_nonce,
                           DiscoveredRetroProxy *out) {
  if (!out || raw.size() < 12u || raw.size() > kMaxDiscoveryReplyBytes) {
    return false;
  }
  if (!is_printable_ascii_only(raw)) {
    return false;
  }
  if (raw.substr(0, 7) != "BSRP1! ") {
    return false;
  }
  // Never accept link-local / cloud metadata addresses (169.254.0.0/16) or 0.0.0.0.
  const uint32_t raw_ip = sender_ip.value();
  if (raw_ip == 0u || (raw_ip & 0xFFFF0000u) == 0xA9FE0000u) {
    return false;
  }

  uint16_t version = 0u;
  uint16_t http_port = 0u;
  uint16_t cnp_port = 0u;
  std::string caps;
  std::string name;
  std::string got_nonce;

  std::string_view rest = raw.substr(7);
  while (!rest.empty()) {
    while (!rest.empty() && rest.front() == ' ') {
      rest.remove_prefix(1);
    }
    if (rest.empty()) {
      break;
    }
    const std::size_t sp = rest.find(' ');
    const std::string_view tok =
        (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
    const std::size_t eq = tok.find('=');
    if (eq != std::string_view::npos && eq > 0u && eq + 1u < tok.size()) {
      const std::string_view k = tok.substr(0, eq);
      const std::string_view v = tok.substr(eq + 1u);
      if (k == "v") {
        if (!parse_u16_strict(v, &version)) return false;
      } else if (k == "http") {
        if (!parse_u16_strict(v, &http_port)) return false;
      } else if (k == "cnp") {
        if (!parse_u16_strict(v, &cnp_port)) return false;
      } else if (k == "caps") {
        caps = sanitize_caps(v);
      } else if (k == "name") {
        name = sanitize_label(v, 32u);
      } else if (k == "nonce") {
        got_nonce = std::string(v);
      }
      // Deliberately ignore any "ip=" field so responders cannot spoof another host.
    }
    if (sp == std::string_view::npos) {
      break;
    }
    rest.remove_prefix(sp + 1u);
  }

  if (version != 1u || http_port == 0u) {
    return false;
  }
  if (!expected_nonce.empty() && got_nonce != expected_nonce) {
    return false;
  }

  out->ip = sender_ip;
  out->http_port = http_port;
  out->cnp_port = cnp_port;
  out->is_same_machine = ((raw_ip & 0xFF000000u) == 0x7F000000u);
  out->capabilities = caps.empty() ? "http" : std::move(caps);
  out->name = name.empty() ? "Retro-Net-Proxy" : std::move(name);
  return true;
}

std::vector<DiscoveredRetroProxy> discover_retro_proxies(
    const DiscoveryQueryOptions &options) {
  std::vector<DiscoveredRetroProxy> results;
#if defined(__EMSCRIPTEN__) || (defined(C64ERMU_COMPETITION_BUILD) && C64ERMU_COMPETITION_BUILD)
  (void)options;
  return results;
#else
  if (options.offline || options.discovery_port == 0u ||
      (!options.scan_loopback && !options.scan_lan)) {
    return results;
  }
#if defined(_WIN32)
  if (!ensure_winsock_ready()) {
    return results;
  }
  SOCKET sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) {
    return results;
  }
#else
  int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    return results;
  }
#endif

  int bcast = 1;
  ::setsockopt(sock, SOL_SOCKET, SO_BROADCAST,
               reinterpret_cast<const char *>(&bcast), sizeof(bcast));

  // Generate 8-hex-char random nonce to reject blind off-path forged replies.
  std::random_device rd;
  const uint32_t rnd = rd();
  char nonce_buf[16];
  std::snprintf(nonce_buf, sizeof(nonce_buf), "%08x", static_cast<unsigned>(rnd));
  const std::string nonce(nonce_buf);
  const std::string probe = "BSRP1? " + nonce;

  auto send_probe = [&](const char *ip_str) {
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(options.discovery_port);
    if (::inet_pton(AF_INET, ip_str, &dst.sin_addr) == 1) {
#if defined(_WIN32)
      ::sendto(sock, probe.data(), static_cast<int>(probe.size()), 0,
               reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
#else
      ::sendto(sock, probe.data(), probe.size(), 0,
               reinterpret_cast<const sockaddr *>(&dst), sizeof(dst));
#endif
    }
  };

  if (options.scan_loopback) {
    send_probe("127.0.0.1");
  }
  if (options.scan_lan) {
    send_probe("255.255.255.255");
  }

  const int clamped_timeout = std::clamp(options.timeout_ms, 20, 3000);
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(clamped_timeout);

  while (results.size() < kMaxDiscoveredProxies) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      break;
    }
    const int rem_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    const int wait_ms = std::max(1, rem_ms);

#if defined(_WIN32)
    WSAPOLLFD pfd{};
    pfd.fd = sock;
    pfd.events = POLLRDNORM;
    if (::WSAPoll(&pfd, 1, wait_ms) <= 0) {
      break;
    }
#else
    struct pollfd pfd{};
    pfd.fd = sock;
    pfd.events = POLLIN;
    if (::poll(&pfd, 1, wait_ms) <= 0) {
      break;
    }
#endif

    char buf[kMaxDiscoveryReplyBytes + 16];
    sockaddr_in from{};
    socklen_t from_len = sizeof(from);
#if defined(_WIN32)
    const int n = ::recvfrom(sock, buf, static_cast<int>(sizeof(buf)), 0,
                             reinterpret_cast<sockaddr *>(&from), &from_len);
#else
    const ssize_t n = ::recvfrom(sock, buf, sizeof(buf), 0,
                                 reinterpret_cast<sockaddr *>(&from), &from_len);
#endif
    if (n <= 0) {
      continue;
    }

    const Ipv4Address sender_ip(ntohl(from.sin_addr.s_addr));
    DiscoveredRetroProxy entry;
    if (!parse_discovery_reply(std::string_view(buf, static_cast<std::size_t>(n)),
                               sender_ip, nonce, &entry)) {
      continue;
    }
    bool dup = false;
    for (const auto &existing : results) {
      if (existing.ip == entry.ip &&
          existing.http_port == entry.http_port &&
          existing.cnp_port == entry.cnp_port) {
        dup = true;
        break;
      }
    }
    if (!dup) {
      results.push_back(std::move(entry));
    }
  }

#if defined(_WIN32)
  ::closesocket(sock);
#else
  ::close(sock);
#endif
  return results;
#endif
}

} // namespace umnet
