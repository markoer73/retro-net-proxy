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
 * @file proxy_discovery.hpp
 * @brief Clean-room BSRP1 UDP auto-discovery protocol for locating standalone
 *        BreadSurf RetroNetProxy daemons on the same host or local network.
 *
 * Shared byte-for-byte between c64ermu and standalone retro-net-proxy so
 * c64ermu, BreadSurf 64/128, VICE helpers, and C64 OS tools can detect
 * standalone proxy servers on localhost or the home LAN safely.
 */

#ifndef C64ERMU_UMNET_PROXY_DISCOVERY_HPP
#define C64ERMU_UMNET_PROXY_DISCOVERY_HPP

#include "umnet/ip_address.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace umnet {

/** @brief Default UDP port for BSRP1 RetroNetProxy auto-discovery. */
inline constexpr uint16_t kDefaultDiscoveryPort = 6408u;

/** @brief Maximum accepted UDP probe packet length in bytes. */
inline constexpr std::size_t kMaxDiscoveryProbeBytes = 64u;

/** @brief Maximum accepted UDP reply packet length in bytes. */
inline constexpr std::size_t kMaxDiscoveryReplyBytes = 256u;

/** @brief Maximum replies emitted per second by a discovery responder. */
inline constexpr int kMaxDiscoveryRepliesPerSec = 8;

/** @brief Maximum unique proxies collected per client scan. */
inline constexpr std::size_t kMaxDiscoveredProxies = 16u;

/** @brief Metadata advertised by a standalone RetroNetProxy responder. */
struct DiscoveryAnnouncement {
  uint16_t http_port = 8080u;
  uint16_t cnp_port = 0u;
  bool https_upgrade = true;
  bool js_lite = true;
  bool images_enabled = true;
  std::string name = "Retro-Net-Proxy";
};

/** @brief Parsed result for one discovered standalone RetroNetProxy. */
struct DiscoveredRetroProxy {
  Ipv4Address ip;
  uint16_t http_port = 0u;
  uint16_t cnp_port = 0u;
  bool is_same_machine = false;
  std::string capabilities;
  std::string name;
};

/** @brief Options controlling client-side local & LAN discovery probes. */
struct DiscoveryQueryOptions {
  uint16_t discovery_port = kDefaultDiscoveryPort;
  int timeout_ms = 250;
  bool scan_loopback = true;
  bool scan_lan = true;
  bool offline = false;
};

/**
 * @brief Token-bucket rate limiter capping responder replies to prevent
 *        UDP reflection / flood amplification.
 */
class DiscoveryRateLimiter {
 public:
  /** @brief Check whether a reply is allowed at @p now_ms monotonic ms. */
  bool allow(uint64_t now_ms);

 private:
  uint64_t window_start_ms_ = 0u;
  int count_in_window_ = 0;
};

/**
 * @brief Parse and validate a BSRP1 client discovery probe.
 *
 * Accepts `"BSRP1?"` or `"BSRP1? <1..16 hex nonce>"` (`<= 64 B`, ASCII only).
 * @return true on valid probe, false fail-closed otherwise.
 */
bool parse_discovery_probe(std::string_view raw, std::string *out_nonce = nullptr);

/**
 * @brief Format a sanitized, bounded BSRP1 discovery reply (`<= 256 B`).
 */
std::string format_discovery_reply(const DiscoveryAnnouncement &ann,
                                   std::string_view nonce = {});

/**
 * @brief Parse and validate a BSRP1 reply, binding IP strictly to @p sender_ip.
 *
 * Rejects oversized/control-char payloads, mismatched nonces (when
 * @p expected_nonce is non-empty), zero HTTP port, and cloud metadata IPs
 * (`169.254.169.254`). Any `ip=` field inside the packet body is ignored.
 */
bool parse_discovery_reply(std::string_view raw,
                           Ipv4Address sender_ip,
                           std::string_view expected_nonce,
                           DiscoveredRetroProxy *out);

/**
 * @brief Probe localhost (`127.0.0.1`) and/or the local LAN broadcast domain
 *        for running standalone RetroNetProxy daemons.
 *
 * Returns empty immediately when @p options.offline is true or in Competition /
 * WebAssembly builds. Read-only advisory scan; never auto-rewires networking.
 */
std::vector<DiscoveredRetroProxy> discover_retro_proxies(
    const DiscoveryQueryOptions &options = DiscoveryQueryOptions{});

} // namespace umnet

#endif // C64ERMU_UMNET_PROXY_DISCOVERY_HPP
