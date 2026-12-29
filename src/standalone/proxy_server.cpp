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
 * @file proxy_server.cpp
 * @brief Hardened standalone HTTP/1.0 TCP listener wrapping c64ermu's canonical
 *        umnet::RetroNetProxy.
 */

#include "standalone/proxy_server.hpp"
#include "utils_helpers/util.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <sstream>

namespace breadsurf {

namespace {

bool ensure_winsock_initialized() {
#if defined(_WIN32)
  static std::once_flag s_once;
  static bool s_ok = false;
  std::call_once(s_once, []() {
    WSADATA wsa{};
    s_ok = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  });
  return s_ok;
#else
  return true;
#endif
}

void close_socket(int fd) {
  if (fd >= 0) {
#if defined(_WIN32)
    ::closesocket(static_cast<SOCKET>(fd));
#else
    ::close(fd);
#endif
  }
}

void set_socket_timeouts(int fd, int seconds) {
#if defined(_WIN32)
  const DWORD timeout_ms = static_cast<DWORD>(seconds * 1000);
  ::setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char *>(&timeout_ms), sizeof(timeout_ms));
  ::setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_SNDTIMEO,
               reinterpret_cast<const char *>(&timeout_ms), sizeof(timeout_ms));
#else
  struct timeval tv{};
  tv.tv_sec = seconds;
  tv.tv_usec = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool poll_socket_readable(int fd, int timeout_ms) {
#if defined(_WIN32)
  WSAPOLLFD pfd{};
  pfd.fd = static_cast<SOCKET>(fd);
  pfd.events = POLLRDNORM;
  return ::WSAPoll(&pfd, 1, timeout_ms) > 0;
#else
  struct pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLIN;
  return ::poll(&pfd, 1, timeout_ms) > 0;
#endif
}

void send_all(int fd, std::string_view data) {
  std::size_t off = 0;
  while (off < data.size()) {
#if defined(_WIN32)
    const int chunk = static_cast<int>(
        std::min<std::size_t>(data.size() - off, 65536u));
    const int n = ::send(static_cast<SOCKET>(fd), data.data() + off, chunk, 0);
#else
    const ssize_t n = ::send(fd, data.data() + off, data.size() - off, 0);
#endif
    if (n <= 0) {
      break;
    }
    off += static_cast<std::size_t>(n);
  }
}

std::string build_simple_http_error(int code, std::string_view reason,
                                    std::string_view detail) {
  std::ostringstream body;
  body << "<html><head><title>" << code << " " << reason
       << "</title></head><body><h1>" << code << " " << reason
       << "</h1><p>" << detail << "</p></body></html>\r\n";
  const std::string body_str = body.str();

  std::ostringstream resp;
  resp << "HTTP/1.0 " << code << " " << reason << "\r\n"
       << "Content-Type: text/html; charset=us-ascii\r\n"
       << "Content-Length: " << body_str.size() << "\r\n"
       << "Connection: close\r\n\r\n"
       << body_str;
  return resp.str();
}

bool parse_port_value(std::string_view text, uint16_t *out) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  uint32_t val = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    val = val * 10u + static_cast<uint32_t>(c - '0');
  }
  if (val == 0 || val > 65535u) {
    return false;
  }
  *out = static_cast<uint16_t>(val);
  return true;
}

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

/**
 * @brief Normalize HTTP/1.x absolute-form proxy requests
 *        ("GET http://host[:port]/path HTTP/1.0") to origin-form
 *        ("GET /path HTTP/1.0" + "Host: host[:port]") so canonical
 *        umnet::RetroNetProxy::handle_http_request_sync() handles both
 *        transparent and explicit-proxy clients identically.
 */
bool normalize_proxy_request(std::string_view raw,
                             std::string *out_normalized,
                             int *out_error_code,
                             std::string *out_error_reason) {
  const std::size_t line_end = raw.find("\r\n");
  if (line_end == std::string_view::npos) {
    *out_error_code = 400;
    *out_error_reason = "Malformed HTTP request line";
    return false;
  }

  const std::string_view req_line = raw.substr(0, line_end);
  const std::size_t sp1 = req_line.find(' ');
  if (sp1 == std::string_view::npos) {
    *out_error_code = 400;
    *out_error_reason = "Missing HTTP request target";
    return false;
  }
  const std::string_view method = req_line.substr(0, sp1);
  if (method != "GET" && method != "HEAD") {
    *out_error_code = 405;
    *out_error_reason = "Only GET and HEAD methods are permitted";
    return false;
  }

  const std::size_t sp2 = req_line.find(' ', sp1 + 1);
  const std::string_view target =
      (sp2 == std::string_view::npos)
          ? req_line.substr(sp1 + 1)
          : req_line.substr(sp1 + 1, sp2 - (sp1 + 1));
  const std::string_view version =
      (sp2 == std::string_view::npos) ? "HTTP/1.0" : req_line.substr(sp2 + 1);

  const std::string_view rest = raw.substr(line_end + 2);

  // Origin-form request ("GET /foo HTTP/1.0") passes straight through.
  if (!target.empty() && target[0] == '/') {
    *out_normalized = std::string(raw);
    return true;
  }

  // Absolute-form proxy request ("GET http://host[:port]/path HTTP/1.0").
  const std::string lower_prefix =
      to_lower_ascii(target.substr(0, std::min<std::size_t>(target.size(), 8)));
  std::size_t auth_start = 0;
  if (lower_prefix.rfind("http://", 0) == 0) {
    auth_start = 7;
  } else if (lower_prefix.rfind("https://", 0) == 0) {
    // BreadSurf / retro clients requesting https:// via proxy are upgraded by
    // RetroNetProxy's HTTPS-first fetcher using the host + origin path.
    auth_start = 8;
  } else {
    *out_error_code = 400;
    *out_error_reason = "Unsupported request URI scheme";
    return false;
  }

  const std::string_view after_scheme = target.substr(auth_start);
  const std::size_t slash = after_scheme.find('/');
  const std::string_view authority =
      (slash == std::string_view::npos) ? after_scheme : after_scheme.substr(0, slash);
  const std::string_view path =
      (slash == std::string_view::npos) ? std::string_view("/") : after_scheme.substr(slash);

  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    *out_error_code = 400;
    *out_error_reason = "Invalid proxy authority";
    return false;
  }

  // Check if a Host: header is already present; if not, synthesize one from authority.
  bool has_host_header = false;
  {
    const std::string lower_rest = to_lower_ascii(rest);
    if (lower_rest.rfind("host:", 0) == 0 ||
        lower_rest.find("\r\nhost:") != std::string::npos) {
      has_host_header = true;
    }
  }

  std::string rebuilt;
  rebuilt.reserve(raw.size() + authority.size() + 16);
  rebuilt.append(method);
  rebuilt.push_back(' ');
  rebuilt.append(path);
  rebuilt.push_back(' ');
  rebuilt.append(version);
  rebuilt.append("\r\n");
  if (!has_host_header) {
    rebuilt.append("Host: ");
    rebuilt.append(authority);
    rebuilt.append("\r\n");
  }
  rebuilt.append(rest);
  *out_normalized = std::move(rebuilt);
  return true;
}

} // namespace

bool is_loopback_bind(std::string_view ip_text) {
  if (ip_text == "localhost" || ip_text == "::1") {
    return true;
  }
  const auto v4 = umnet::Ipv4Address::parse(std::string(ip_text));
  if (!v4.has_value()) {
    return false;
  }
  const auto lo_base = umnet::Ipv4Address::parse("127.0.0.0");
  return lo_base.has_value() && v4->in_subnet(*lo_base, 8);
}

bool parse_client_cidr(std::string_view text, ClientCidr *out) {
  if (!out) {
    return false;
  }
  const std::size_t slash = text.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= text.size()) {
    return false;
  }
  const auto ip = umnet::Ipv4Address::parse(std::string(text.substr(0, slash)));
  if (!ip.has_value()) {
    return false;
  }
  const std::string_view len_str = text.substr(slash + 1);
  if (len_str.empty() || len_str.size() > 2) {
    return false;
  }
  uint32_t prefix = 0;
  for (char c : len_str) {
    if (c < '0' || c > '9') {
      return false;
    }
    prefix = prefix * 10u + static_cast<uint32_t>(c - '0');
  }
  if (prefix > 32u) {
    return false;
  }
  out->network = *ip;
  out->prefix_len = static_cast<uint8_t>(prefix);
  return true;
}

bool is_client_allowed(umnet::Ipv4Address peer_ip,
                       const std::vector<ClientCidr> &allowlist) {
  if (allowlist.empty()) {
    return true;
  }
  for (const auto &rule : allowlist) {
    if (peer_ip.in_subnet(rule.network, rule.prefix_len)) {
      return true;
    }
  }
  return false;
}

std::string format_cli_usage(std::string_view program_name) {
  std::ostringstream oss;
  oss << "Usage: " << program_name << " [options]\n\n"
      << "Standalone multi-protocol retro network proxy (HTTP/HTTPS, TCP, UDP discovery,\n"
      << "and C64 OS CNP) for BreadSurf 64/128, C64 OS, Contiki, Ultimate 64, VICE,\n"
      << "and real Commodore hardware (byte-for-byte aligned with c64ermu).\n\n"
      << "Options:\n"
      << "  --bind <ipv4>              Listen address (default: 127.0.0.1)\n"
      << "  --port <1..65535>          Listen TCP port (default: 8080)\n"
      << "  --cnp-port <1..65535>      Enable clean-room C64 OS CNP server on TCP port (e.g. 6400)\n"
      << "  --discover-port <port>     UDP port for BSRP1 LAN auto-discovery (default: 6408)\n"
      << "  --no-discover              Disable BSRP1 UDP auto-discovery responder\n"
      << "  --client-allow <cidr>      Restrict proxy clients to IPv4 CIDR (repeatable)\n"
      << "  --allow <cidr>             Allow upstream destination CIDR (repeatable)\n"
      << "  --deny <cidr>              Deny upstream destination CIDR (repeatable)\n"
      << "  --no-https-upgrade         Disable automatic HTTP-to-HTTPS upgrade\n"
      << "  --no-emulate-tags          Disable modern HTML/CSS tag lowering\n"
      << "  --no-images                Disable /__c64img/ retro image links\n"
      << "  --image-mode <mode>        Image mode: off | ascii | petscii (default: ascii)\n"
      << "  --image-width <cols>       Image width: auto | 20 | 32 | 38 | 76\n"
      << "  --user-agent <profile>     Upstream UA: breadsurf | mobile | desktop\n"
      << "  --js-mode <mode>           Tier-2 JS: off | lite | hardware (default: lite)\n"
      << "  --cacert <file>            Explicit PEM CA bundle file\n"
      << "  -k, --insecure             Disable upstream TLS cert checks (diagnostic only)\n"
      << "  -v, --verbose              Enable diagnostic proxy logging to stderr\n"
      << "  -h, --help                 Show this help message\n"
      << "  --version                  Show version information\n";
  return oss.str();
}

bool parse_cli_args(int argc, const char *const *argv,
                    ServerConfig *out, std::string *error) {
  if (!out) {
    if (error) *error = "Null ServerConfig output pointer";
    return false;
  }
  ServerConfig cfg;

  auto next_val = [&](int &idx, const char *flag, std::string_view *val) -> bool {
    if (idx + 1 >= argc || !argv[idx + 1]) {
      if (error) *error = std::string("Missing value for ") + flag;
      return false;
    }
    *val = argv[++idx];
    return true;
  };

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i] ? std::string_view(argv[i]) : std::string_view();
    if (arg == "-h" || arg == "--help") {
      cfg.show_help = true;
    } else if (arg == "--version") {
      cfg.show_version = true;
    } else if (arg == "-v" || arg == "--verbose") {
      cfg.verbose = true;
    } else if (arg == "-k" || arg == "--insecure") {
      cfg.insecure_ssl = true;
    } else if (arg == "--no-https-upgrade") {
      cfg.proxy_cfg.https_upgrade = false;
    } else if (arg == "--no-emulate-tags") {
      cfg.proxy_cfg.emulate_unsupported_tags = false;
    } else if (arg == "--no-images") {
      cfg.proxy_cfg.images_enabled = false;
    } else if (arg == "--bind") {
      std::string_view v;
      if (!next_val(i, "--bind", &v)) return false;
      if (!umnet::Ipv4Address::parse(std::string(v)).has_value()) {
        if (error) *error = "Invalid IPv4 address for --bind: " + std::string(v);
        return false;
      }
      cfg.bind_address = std::string(v);
    } else if (arg == "--port") {
      std::string_view v;
      if (!next_val(i, "--port", &v)) return false;
      if (!parse_port_value(v, &cfg.port)) {
        if (error) *error = "Invalid TCP port for --port: " + std::string(v);
        return false;
      }
    } else if (arg == "--cnp-port") {
      std::string_view v;
      if (!next_val(i, "--cnp-port", &v)) return false;
      if (!parse_port_value(v, &cfg.cnp_port)) {
        if (error) *error = "Invalid TCP port for --cnp-port: " + std::string(v);
        return false;
      }
      cfg.cnp_enabled = true;
    } else if (arg == "--discover-port") {
      std::string_view v;
      if (!next_val(i, "--discover-port", &v)) return false;
      if (!parse_port_value(v, &cfg.discovery_port)) {
        if (error) *error = "Invalid UDP port for --discover-port: " + std::string(v);
        return false;
      }
      cfg.discovery_enabled = true;
    } else if (arg == "--no-discover") {
      cfg.discovery_enabled = false;
    } else if (arg == "--image-mode") {
      std::string_view v;
      if (!next_val(i, "--image-mode", &v)) return false;
      bool valid = false;
      cfg.proxy_cfg.image_mode = umnet::parse_retro_image_mode(v, &valid);
      if (!valid) {
        if (error) *error = "Invalid --image-mode (expected off|ascii|petscii): " + std::string(v);
        return false;
      }
    } else if (arg == "--image-width") {
      std::string_view v;
      if (!next_val(i, "--image-width", &v)) return false;
      bool valid = false;
      cfg.proxy_cfg.image_width_cols = umnet::parse_retro_image_width(v, &valid);
      if (!valid) {
        if (error) *error = "Invalid --image-width (expected auto|20|32|38|76): " + std::string(v);
        return false;
      }
    } else if (arg == "--user-agent") {
      std::string_view v;
      if (!next_val(i, "--user-agent", &v)) return false;
      bool valid = false;
      cfg.proxy_cfg.user_agent_mode = umnet::parse_retro_user_agent_mode(v, &valid);
      if (!valid) {
        if (error) *error = "Invalid --user-agent (expected breadsurf|mobile|desktop): " + std::string(v);
        return false;
      }
    } else if (arg == "--js-mode") {
      std::string_view v;
      if (!next_val(i, "--js-mode", &v)) return false;
      bool valid = false;
      cfg.proxy_cfg.js_mode = umnet::parse_retro_js_mode(v, &valid);
      if (!valid) {
        if (error) *error = "Invalid --js-mode (expected off|lite|hardware): " + std::string(v);
        return false;
      }
    } else if (arg == "--allow") {
      std::string_view v;
      if (!next_val(i, "--allow", &v)) return false;
      if (!cfg.policy.add_rule("allow " + std::string(v))) {
        if (error) *error = "Rejected --allow CIDR rule: " + std::string(v);
        return false;
      }
    } else if (arg == "--deny") {
      std::string_view v;
      if (!next_val(i, "--deny", &v)) return false;
      if (!cfg.policy.add_rule("deny " + std::string(v))) {
        if (error) *error = "Rejected --deny CIDR rule: " + std::string(v);
        return false;
      }
    } else if (arg == "--client-allow") {
      std::string_view v;
      if (!next_val(i, "--client-allow", &v)) return false;
      ClientCidr cidr;
      if (!parse_client_cidr(v, &cidr)) {
        if (error) *error = "Invalid IPv4 CIDR for --client-allow: " + std::string(v);
        return false;
      }
      cfg.client_allowlist.push_back(cidr);
    } else if (arg == "--cacert" || arg == "--ca-bundle") {
      std::string_view v;
      if (!next_val(i, "--cacert", &v)) return false;
      cfg.ca_bundle_path = std::string(v);
    } else {
      if (error) *error = "Unknown option: " + std::string(arg);
      return false;
    }
  }

  *out = std::move(cfg);
  return true;
}

RetroProxyServer::RetroProxyServer(ServerConfig config)
    : config_(std::move(config)) {
  config_.proxy_cfg.enabled = true;
  proxy_.set_config(config_.proxy_cfg);
}

RetroProxyServer::~RetroProxyServer() {
  stop();
}

std::string RetroProxyServer::handle_raw_request(std::string_view raw_request,
                                                 bool oversized) {
  if (oversized || raw_request.size() > umnet::RetroNetProxy::kMaxRequestBytes) {
    return build_simple_http_error(
        413, "Payload Too Large",
        "Request headers exceeded maximum safe limit (8192 bytes).");
  }

  std::string normalized;
  int err_code = 400;
  std::string err_reason;
  if (!normalize_proxy_request(raw_request, &normalized, &err_code, &err_reason)) {
    const std::string_view status_text =
        (err_code == 405) ? "Method Not Allowed" : "Bad Request";
    return build_simple_http_error(err_code, status_text, err_reason);
  }

  return proxy_.handle_http_request_sync(normalized, 0u, config_.policy);
}

bool RetroProxyServer::start(std::string *error) {
  if (running_.load()) {
    return true;
  }
  if (!ensure_winsock_initialized()) {
    if (error) *error = "WSAStartup() failed";
    return false;
  }

  const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
  if (fd < 0) {
    if (error) *error = "socket() failed";
    return false;
  }

  int reuse = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char *>(&reuse), sizeof(reuse));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(config_.port);
  if (::inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) != 1) {
    close_socket(fd);
    if (error) *error = "Invalid bind IPv4 address";
    return false;
  }

  if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
    close_socket(fd);
    if (error) *error = "bind() failed (address or port already in use?)";
    return false;
  }

  if (::listen(fd, 16) != 0) {
    close_socket(fd);
    if (error) *error = "listen() failed";
    return false;
  }

  sockaddr_in bound{};
  socklen_t bound_len = sizeof(bound);
  if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &bound_len) == 0) {
    bound_port_.store(ntohs(bound.sin_port));
  } else {
    bound_port_.store(config_.port);
  }

  listen_fd_ = fd;

  if (config_.cnp_enabled) {
    const int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (cfd < 0) {
      close_socket(listen_fd_);
      listen_fd_ = -1;
      if (error) *error = "CNP socket() failed";
      return false;
    }
    ::setsockopt(cfd, SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char *>(&reuse), sizeof(reuse));
    sockaddr_in caddr{};
    caddr.sin_family = AF_INET;
    caddr.sin_port = htons(config_.cnp_port);
    ::inet_pton(AF_INET, config_.bind_address.c_str(), &caddr.sin_addr);
    if (::bind(cfd, reinterpret_cast<sockaddr *>(&caddr), sizeof(caddr)) != 0 ||
        ::listen(cfd, 16) != 0) {
      close_socket(cfd);
      close_socket(listen_fd_);
      listen_fd_ = -1;
      if (error) *error = "CNP bind/listen() failed (port already in use?)";
      return false;
    }
    sockaddr_in cbound{};
    socklen_t cbound_len = sizeof(cbound);
    if (::getsockname(cfd, reinterpret_cast<sockaddr *>(&cbound), &cbound_len) == 0) {
      bound_cnp_port_.store(ntohs(cbound.sin_port));
    } else {
      bound_cnp_port_.store(config_.cnp_port);
    }
    cnp_listen_fd_ = cfd;
  }

  if (config_.discovery_enabled) {
    const int dfd = static_cast<int>(::socket(AF_INET, SOCK_DGRAM, 0));
    if (dfd >= 0) {
      int dreuse = 1;
      ::setsockopt(dfd, SOL_SOCKET, SO_REUSEADDR,
                   reinterpret_cast<const char *>(&dreuse), sizeof(dreuse));
      sockaddr_in daddr{};
      daddr.sin_family = AF_INET;
      daddr.sin_port = htons(config_.discovery_port);
      if (is_loopback_bind(config_.bind_address)) {
        ::inet_pton(AF_INET, "127.0.0.1", &daddr.sin_addr);
      } else {
        daddr.sin_addr.s_addr = htonl(INADDR_ANY);
      }
      if (::bind(dfd, reinterpret_cast<sockaddr *>(&daddr), sizeof(daddr)) == 0) {
        sockaddr_in dbound{};
        socklen_t dbound_len = sizeof(dbound);
        if (::getsockname(dfd, reinterpret_cast<sockaddr *>(&dbound), &dbound_len) == 0) {
          bound_discovery_port_.store(ntohs(dbound.sin_port));
        } else {
          bound_discovery_port_.store(config_.discovery_port);
        }
        discovery_fd_ = dfd;
      } else {
        close_socket(dfd);
        bound_discovery_port_.store(0);
      }
    }
  }

  running_.store(true);
  accept_thread_ = std::thread(&RetroProxyServer::accept_loop, this);
  if (cnp_listen_fd_ >= 0) {
    cnp_accept_thread_ = std::thread(&RetroProxyServer::cnp_accept_loop, this);
  }
  if (discovery_fd_ >= 0) {
    discovery_thread_ = std::thread(&RetroProxyServer::discovery_loop, this);
  }
  return true;
}

void RetroProxyServer::stop() {
  if (!running_.exchange(false)) {
    return;
  }
  if (listen_fd_ >= 0) {
    close_socket(listen_fd_);
    listen_fd_ = -1;
  }
  if (cnp_listen_fd_ >= 0) {
    close_socket(cnp_listen_fd_);
    cnp_listen_fd_ = -1;
  }
  if (discovery_fd_ >= 0) {
    close_socket(discovery_fd_);
    discovery_fd_ = -1;
  }
  bound_discovery_port_.store(0);
  if (accept_thread_.joinable()) {
    accept_thread_.join();
  }
  if (cnp_accept_thread_.joinable()) {
    cnp_accept_thread_.join();
  }
  if (discovery_thread_.joinable()) {
    discovery_thread_.join();
  }
  // Wait briefly for any active worker threads to finish cleanly.
  for (int i = 0; i < 50 && active_workers_.load() > 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

void RetroProxyServer::accept_loop() {
  while (running_.load()) {
    if (listen_fd_ < 0) {
      break;
    }

    if (!poll_socket_readable(listen_fd_, 100)) {
      continue;
    }

    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    const int client_fd = static_cast<int>(
        ::accept(listen_fd_, reinterpret_cast<sockaddr *>(&peer), &peer_len));
    if (client_fd < 0) {
      continue;
    }

    const umnet::Ipv4Address peer_ip(ntohl(peer.sin_addr.s_addr));
    if (!is_client_allowed(peer_ip, config_.client_allowlist)) {
      send_all(client_fd,
               build_simple_http_error(403, "Forbidden",
                                       "Client IP address is not in --client-allow list."));
      close_socket(client_fd);
      continue;
    }

    const std::size_t current = active_workers_.fetch_add(1) + 1;
    if (current > kMaxConcurrentConnections) {
      active_workers_.fetch_sub(1);
      send_all(client_fd,
               build_simple_http_error(503, "Service Unavailable",
                                       "Too many concurrent proxy connections."));
      close_socket(client_fd);
      continue;
    }

    std::thread([this, client_fd, peer_ip]() {
      handle_client_socket(client_fd, peer_ip);
      active_workers_.fetch_sub(1);
    }).detach();
  }
}

void RetroProxyServer::handle_client_socket(int client_fd,
                                            umnet::Ipv4Address peer_ip) {
  (void)peer_ip;
  set_socket_timeouts(client_fd, kClientTimeoutSec);

  std::string raw;
  raw.reserve(1024);
  char buf[1024];
  bool oversized = false;

  while (raw.find("\r\n\r\n") == std::string::npos) {
#if defined(_WIN32)
    const int n = ::recv(static_cast<SOCKET>(client_fd), buf,
                         static_cast<int>(sizeof(buf)), 0);
#else
    const ssize_t n = ::recv(client_fd, buf, sizeof(buf), 0);
#endif
    if (n <= 0) {
      break;
    }
    raw.append(buf, static_cast<std::size_t>(n));
    if (raw.size() > umnet::RetroNetProxy::kMaxRequestBytes) {
      oversized = true;
      break;
    }
  }

  if (!raw.empty()) {
    const std::string response = handle_raw_request(raw, oversized);
    send_all(client_fd, response);
  }
  close_socket(client_fd);
}

void RetroProxyServer::cnp_accept_loop() {
  while (running_.load()) {
    if (cnp_listen_fd_ < 0) {
      break;
    }

    if (!poll_socket_readable(cnp_listen_fd_, 100)) {
      continue;
    }

    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    const int client_fd = static_cast<int>(
        ::accept(cnp_listen_fd_, reinterpret_cast<sockaddr *>(&peer), &peer_len));
    if (client_fd < 0) {
      continue;
    }

    const umnet::Ipv4Address peer_ip(ntohl(peer.sin_addr.s_addr));
    if (!is_client_allowed(peer_ip, config_.client_allowlist)) {
      close_socket(client_fd);
      continue;
    }

    const std::size_t current = active_workers_.fetch_add(1) + 1;
    if (current > kMaxConcurrentConnections) {
      active_workers_.fetch_sub(1);
      close_socket(client_fd);
      continue;
    }

    std::thread([this, client_fd, peer_ip]() {
      handle_cnp_client_socket(client_fd, peer_ip);
      active_workers_.fetch_sub(1);
    }).detach();
  }
}

void RetroProxyServer::handle_cnp_client_socket(int client_fd,
                                                umnet::Ipv4Address peer_ip) {
  (void)peer_ip;
  set_socket_timeouts(client_fd, kClientTimeoutSec);

  umnet::CnpConfig cnp_cfg;
  cnp_cfg.policy = config_.policy;
  umnet::CnpSession session(
      cnp_cfg,
      [this](const std::string &host, uint16_t port,
             const std::string &raw_req) -> std::string {
        (void)host;
        (void)port;
        return handle_raw_request(raw_req, false);
      });

  uint8_t buf[1024];
  while (running_.load()) {
#if defined(_WIN32)
    const int n = ::recv(static_cast<SOCKET>(client_fd),
                         reinterpret_cast<char *>(buf),
                         static_cast<int>(sizeof(buf)), 0);
#else
    const ssize_t n = ::recv(client_fd, reinterpret_cast<char *>(buf), sizeof(buf), 0);
#endif
    if (n <= 0) {
      break;
    }
    session.feed_bytes(buf, static_cast<std::size_t>(n));
    if (session.has_output()) {
      const std::vector<uint8_t> out = session.take_output();
      send_all(client_fd,
               std::string_view(reinterpret_cast<const char *>(out.data()), out.size()));
    }
  }
  close_socket(client_fd);
}

void RetroProxyServer::discovery_loop() {
  umnet::DiscoveryRateLimiter limiter;
  char buf[umnet::kMaxDiscoveryProbeBytes + 16];
  while (running_.load()) {
    if (discovery_fd_ < 0) {
      break;
    }
    if (!poll_socket_readable(discovery_fd_, 100)) {
      continue;
    }
    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
#if defined(_WIN32)
    const int n = ::recvfrom(static_cast<SOCKET>(discovery_fd_), buf,
                             static_cast<int>(sizeof(buf)), 0,
                             reinterpret_cast<sockaddr *>(&peer), &peer_len);
#else
    const ssize_t n = ::recvfrom(discovery_fd_, buf, sizeof(buf), 0,
                                 reinterpret_cast<sockaddr *>(&peer), &peer_len);
#endif
    if (n <= 0) {
      continue;
    }
    const umnet::Ipv4Address peer_ip(ntohl(peer.sin_addr.s_addr));
    if (!is_client_allowed(peer_ip, config_.client_allowlist)) {
      continue;
    }
    std::string nonce;
    if (!umnet::parse_discovery_probe(
            std::string_view(buf, static_cast<std::size_t>(n)), &nonce)) {
      continue;
    }
    const uint64_t now_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    if (!limiter.allow(now_ms)) {
      continue;
    }

    umnet::DiscoveryAnnouncement ann;
    ann.http_port = bound_port_.load();
    ann.cnp_port = bound_cnp_port_.load();
    ann.https_upgrade = config_.proxy_cfg.https_upgrade;
    ann.js_lite = (config_.proxy_cfg.js_mode != umnet::RetroJsMode::kOff);
    ann.images_enabled = config_.proxy_cfg.images_enabled;
    ann.name = "Retro-Net-Proxy";
    const std::string reply = umnet::format_discovery_reply(ann, nonce);
#if defined(_WIN32)
    ::sendto(static_cast<SOCKET>(discovery_fd_), reply.data(),
             static_cast<int>(reply.size()), 0,
             reinterpret_cast<const sockaddr *>(&peer), peer_len);
#else
    ::sendto(discovery_fd_, reply.data(), reply.size(), 0,
             reinterpret_cast<const sockaddr *>(&peer), peer_len);
#endif
  }
}

} // namespace breadsurf
