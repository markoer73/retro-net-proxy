/*
 * BreadSurf Standalone RetroNetProxy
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
 * @file proxy_server.hpp
 * @brief Hardened standalone HTTP/1.0 TCP listener wrapping c64ermu's canonical
 *        umnet::RetroNetProxy for real Commodore 64 hardware and standalone
 *        BreadSurf / Contiki setups.
 */

#ifndef BREADSURF_RETRO_HTTP_PROXY_SERVER_HPP
#define BREADSURF_RETRO_HTTP_PROXY_SERVER_HPP

#include "umnet/cnp_server.hpp"
#include "umnet/destination_policy.hpp"
#include "umnet/ip_address.hpp"
#include "umnet/proxy_discovery.hpp"
#include "umnet/retro_net_proxy.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace breadsurf {

/** @brief IPv4 CIDR rule used for optional client access control. */
struct ClientCidr {
  umnet::Ipv4Address network;
  uint8_t prefix_len = 32;
};

/** @brief Runtime configuration for the standalone RetroNetProxy server. */
struct ServerConfig {
  /** Loopback-only by default to prevent accidental open-proxy exposure. */
  std::string bind_address = "127.0.0.1";
  uint16_t port = 8080;
  /** Optional C64 OS Commodore Network Protocol (CNP) TCP listener (--cnp-port). */
  bool cnp_enabled = false;
  uint16_t cnp_port = 0;
  /** Optional BSRP1 UDP LAN/localhost auto-discovery responder (default UDP 6408). */
  bool discovery_enabled = true;
  uint16_t discovery_port = umnet::kDefaultDiscoveryPort;
  umnet::RetroProxyConfig proxy_cfg = []() {
    umnet::RetroProxyConfig cfg;
    cfg.enabled = true;
    return cfg;
  }();
  umnet::DestinationPolicy policy = umnet::DestinationPolicy::default_policy();
  /** Optional peer IPv4 allowlist (empty = allow any peer reachable on bind). */
  std::vector<ClientCidr> client_allowlist;
  std::string ca_bundle_path;
  bool insecure_ssl = false;
  bool verbose = false;
  bool show_help = false;
  bool show_version = false;
};

/** @brief Parse standalone CLI flags into ServerConfig (fail-closed on bad input). */
bool parse_cli_args(int argc, const char *const *argv,
                    ServerConfig *out, std::string *error = nullptr);

/** @brief Print standalone CLI usage banner to stderr/stdout string. */
std::string format_cli_usage(std::string_view program_name);

/** @brief Return true when @p ip_text is a canonical loopback address. */
bool is_loopback_bind(std::string_view ip_text);

/** @brief Parse an IPv4 CIDR string (e.g. "192.168.1.0/24") for client allowlisting. */
bool parse_client_cidr(std::string_view text, ClientCidr *out);

/** @brief Return true when @p peer_ip satisfies @p allowlist (empty = allowed). */
bool is_client_allowed(umnet::Ipv4Address peer_ip,
                       const std::vector<ClientCidr> &allowlist);

/**
 * @brief Hardened multi-threaded HTTP/1.0 proxy server with bounded request
 *        buffering, strict socket timeouts, and concurrency caps.
 */
class RetroProxyServer {
 public:
  /** Hard concurrent worker cap (excess connections immediately get 503). */
  static constexpr std::size_t kMaxConcurrentConnections = 8;
  /** Per-client socket read/write timeout in seconds. */
  static constexpr int kClientTimeoutSec = 5;

  explicit RetroProxyServer(ServerConfig config);
  ~RetroProxyServer();

  RetroProxyServer(const RetroProxyServer &) = delete;
  RetroProxyServer &operator=(const RetroProxyServer &) = delete;

  /** @brief Access underlying canonical RetroNetProxy (e.g. for test fetcher injection). */
  umnet::RetroNetProxy &proxy() { return proxy_; }

  /**
   * @brief Bind and start listening on configured address/port (port 0 picks ephemeral).
   * @param error Optional diagnostic reason on failure.
   */
  bool start(std::string *error = nullptr);

  /** @brief Stop accepting new connections and join worker loop cleanly. */
  void stop();

  /** @brief Actual bound TCP port (useful when port 0 was requested in tests). */
  uint16_t bound_port() const { return bound_port_.load(); }

  /** @brief Actual bound CNP TCP port (0 when CNP listener is disabled). */
  uint16_t bound_cnp_port() const { return bound_cnp_port_.load(); }

  /** @brief Actual bound BSRP1 UDP discovery port (0 when discovery is disabled). */
  uint16_t bound_discovery_port() const { return bound_discovery_port_.load(); }

  /** @brief True while the accept loop is running. */
  bool is_running() const { return running_.load(); }

  /**
   * @brief Normalize an incoming HTTP proxy request (absolute-form or origin-form)
   *        and process it through RetroNetProxy synchronously.
   */
  std::string handle_raw_request(std::string_view raw_request, bool oversized);

 private:
  void accept_loop();
  void cnp_accept_loop();
  void discovery_loop();
  void handle_client_socket(int client_fd, umnet::Ipv4Address peer_ip);
  void handle_cnp_client_socket(int client_fd, umnet::Ipv4Address peer_ip);

  ServerConfig config_;
  umnet::RetroNetProxy proxy_;
  int listen_fd_ = -1;
  int cnp_listen_fd_ = -1;
  int discovery_fd_ = -1;
  std::atomic<uint16_t> bound_port_{0};
  std::atomic<uint16_t> bound_cnp_port_{0};
  std::atomic<uint16_t> bound_discovery_port_{0};
  std::atomic<bool> running_{false};
  std::atomic<std::size_t> active_workers_{0};
  std::thread accept_thread_;
  std::thread cnp_accept_thread_;
  std::thread discovery_thread_;
};

} // namespace breadsurf

#endif // BREADSURF_RETRO_HTTP_PROXY_SERVER_HPP
