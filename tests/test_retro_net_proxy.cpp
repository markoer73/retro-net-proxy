/*
 * Retro Net Proxy — Unit & STRIDE Abuse-Case Tests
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

#include "networking/http_client.hpp"
#include "standalone/c_api.h"
#include "standalone/proxy_server.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define ASSERT_TRUE(cond)                                                    \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      ++g_fail;                                                              \
      return;                                                                \
    }                                                                        \
  } while (0)

#define RUN_TEST(fn)                                                         \
  do {                                                                       \
    const int before = g_fail;                                               \
    fn();                                                                    \
    if (g_fail == before) {                                                  \
      ++g_pass;                                                              \
    }                                                                        \
  } while (0)

std::string send_tcp_request(uint16_t port, const std::string &payload) {
#if defined(_WIN32)
  SOCKET fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return {};
  const DWORD tv_ms = 5000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv_ms), sizeof(tv_ms));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&tv_ms), sizeof(tv_ms));
#else
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return {};

  struct timeval tv;
  tv.tv_sec = 5;
  tv.tv_usec = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

  if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
#if defined(_WIN32)
    ::closesocket(fd);
#else
    ::close(fd);
#endif
    return {};
  }

  std::size_t sent = 0;
  while (sent < payload.size()) {
#if defined(_WIN32)
    const int n = ::send(fd, payload.data() + sent,
                         static_cast<int>(payload.size() - sent), 0);
#else
    const ssize_t n = ::send(fd, payload.data() + sent, payload.size() - sent, 0);
#endif
    if (n <= 0) break;
    sent += static_cast<std::size_t>(n);
  }

  std::string out;
  char buf[2048];
  for (;;) {
#if defined(_WIN32)
    const int n = ::recv(fd, buf, static_cast<int>(sizeof(buf)), 0);
#else
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
#endif
    if (n <= 0) break;
    out.append(buf, static_cast<std::size_t>(n));
  }
#if defined(_WIN32)
  ::closesocket(fd);
#else
  ::close(fd);
#endif
  return out;
}

void test_defaults_loopback_only() {
  breadsurf::ServerConfig cfg;
  ASSERT_TRUE(cfg.bind_address == "127.0.0.1");
  ASSERT_TRUE(cfg.port == 8080);
  ASSERT_TRUE(cfg.proxy_cfg.enabled);
  ASSERT_TRUE(breadsurf::is_loopback_bind("127.0.0.1"));
  ASSERT_TRUE(!breadsurf::is_loopback_bind("0.0.0.0"));
  ASSERT_TRUE(!breadsurf::is_loopback_bind("192.168.1.5"));
}

void test_cli_parsing_valid_and_invalid() {
  const char *argv_ok[] = {
      "retro-net-proxy",
      "--bind", "127.0.0.1",
      "--port", "8123",
      "--image-mode", "petscii",
      "--image-width", "76",
      "--no-https-upgrade",
      "--no-emulate-tags",
      "--allow", "192.168.1.0/24",
      "--client-allow", "192.168.1.0/24",
      "-v",
  };
  breadsurf::ServerConfig cfg;
  std::string err;
  ASSERT_TRUE(breadsurf::parse_cli_args(
      static_cast<int>(sizeof(argv_ok) / sizeof(argv_ok[0])), argv_ok, &cfg, &err));
  ASSERT_TRUE(cfg.port == 8123);
  ASSERT_TRUE(cfg.proxy_cfg.image_mode == umnet::RetroImageMode::kPetscii);
  ASSERT_TRUE(cfg.proxy_cfg.image_width_cols == 76);
  ASSERT_TRUE(!cfg.proxy_cfg.https_upgrade);
  ASSERT_TRUE(!cfg.proxy_cfg.emulate_unsupported_tags);
  ASSERT_TRUE(cfg.policy.user_rule_count() == 1);
  ASSERT_TRUE(cfg.client_allowlist.size() == 1);
  ASSERT_TRUE(cfg.verbose);

  // Abuse: port out of range
  const char *argv_bad_port[] = {"retro-net-proxy", "--port", "70000"};
  ASSERT_TRUE(!breadsurf::parse_cli_args(3, argv_bad_port, &cfg, &err));

  // Abuse: invalid CIDR in --allow
  const char *argv_bad_cidr[] = {"retro-net-proxy", "--allow", "not-a-cidr"};
  ASSERT_TRUE(!breadsurf::parse_cli_args(3, argv_bad_cidr, &cfg, &err));

  // Abuse: unknown flag
  const char *argv_unknown[] = {"retro-net-proxy", "--evil-flag"};
  ASSERT_TRUE(!breadsurf::parse_cli_args(2, argv_unknown, &cfg, &err));
}

void test_client_allowlist_enforcement() {
  breadsurf::ClientCidr cidr;
  ASSERT_TRUE(breadsurf::parse_client_cidr("192.168.10.0/24", &cidr));
  ASSERT_TRUE(!breadsurf::parse_client_cidr("192.168.10.0/33", &cidr));
  ASSERT_TRUE(!breadsurf::parse_client_cidr("garbage", &cidr));

  std::vector<breadsurf::ClientCidr> list = {cidr};
  auto lan_peer = umnet::Ipv4Address::parse("192.168.10.64");
  auto foreign_peer = umnet::Ipv4Address::parse("10.0.0.5");
  ASSERT_TRUE(lan_peer.has_value() && foreign_peer.has_value());
  ASSERT_TRUE(breadsurf::is_client_allowed(*lan_peer, list));
  ASSERT_TRUE(!breadsurf::is_client_allowed(*foreign_peer, list));
}

void test_ca_bundle_validation_fail_closed() {
  std::string err;
  ASSERT_TRUE(!c64ermu::networking::http::Client::validate_ca_bundle_file("", &err));
  ASSERT_TRUE(!c64ermu::networking::http::Client::validate_ca_bundle_file(
      "/nonexistent/path/ca.pem", &err));
}

void test_live_tcp_listener_security_and_proxy() {
  breadsurf::ServerConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0; // Ephemeral port for hermetic test

  breadsurf::RetroProxyServer server(cfg);
  std::atomic<int> upstream_calls{0};
  server.proxy().set_fetcher(
      [&upstream_calls](const umnet::RetroFetchRequest &req) {
        upstream_calls.fetch_add(1);
        umnet::RetroFetchResponse resp;
        resp.ok = true;
        resp.status_code = 200;
        resp.content_type = "text/html; charset=utf-8";
        resp.body = "<html><body><h1>BreadSurf Test</h1><p>Hello from " + req.host + "</p></body></html>";
        return resp;
      });

  std::string err;
  ASSERT_TRUE(server.start(&err));
  const uint16_t port = server.bound_port();
  ASSERT_TRUE(port > 0);

  // 1. Abuse case: oversized HTTP request (> kMaxRequestBytes) -> 413, zero upstream calls
  {
    std::string huge = "GET / HTTP/1.0\r\nHost: example.com\r\nX-Pad: ";
    huge.append(umnet::RetroNetProxy::kMaxRequestBytes + 512, 'A');
    huge += "\r\n\r\n";
    const std::string resp = send_tcp_request(port, huge);
    ASSERT_TRUE(resp.find("413") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() == 0);
  }

  // 2. Abuse case: CONNECT tunnel -> rejected, zero upstream calls
  {
    const std::string resp = send_tcp_request(
        port, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
    ASSERT_TRUE(resp.find("405") != std::string::npos || resp.find("400") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() == 0);
  }

  // 3. Abuse case: SSRF to cloud metadata 169.254.169.254 -> 403, zero upstream calls
  {
    const std::string resp = send_tcp_request(
        port, "GET /latest/meta-data/ HTTP/1.0\r\nHost: 169.254.169.254\r\n\r\n");
    ASSERT_TRUE(resp.find("403") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() == 0);
  }

  // 4. Abuse case: SSRF to loopback 127.0.0.1 -> 403, zero upstream calls
  {
    const std::string resp = send_tcp_request(
        port, "GET http://127.0.0.1/secret HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    ASSERT_TRUE(resp.find("403") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() == 0);
  }

  // 5. Valid GET (absolute-form proxy request) -> 200 OK + X-C64ermu-Upstream-Scheme: https
  {
    const std::string resp = send_tcp_request(
        port, "GET http://93.184.216.34/index.html HTTP/1.0\r\nHost: 93.184.216.34\r\nUser-Agent: BreadSurf/1.0 (C64)\r\n\r\n");
    ASSERT_TRUE(resp.find("HTTP/1.0 200 OK") != std::string::npos);
    ASSERT_TRUE(resp.find("X-C64ermu-Upstream-Scheme: https") != std::string::npos);
    ASSERT_TRUE(resp.find("BreadSurf Test") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() >= 1);
  }

  server.stop();
}

std::string make_cnp_frame(uint8_t type, uint8_t port, const std::string &payload) {
  std::string out;
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(port));
  if (type == 'c') return out;
  const uint8_t dsiz = (payload.size() == 256u) ? 0u : static_cast<uint8_t>(payload.size());
  uint8_t x = 0u;
  for (unsigned char c : payload) x ^= c;
  out.push_back(static_cast<char>(dsiz));
  out.push_back(static_cast<char>(x));
  out += payload;
  return out;
}

void test_cnp_real_tcp_http_and_ssrf() {
  breadsurf::ServerConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;
  cfg.cnp_enabled = true;
  cfg.cnp_port = 0;
  cfg.proxy_cfg.https_upgrade = true;

  breadsurf::RetroProxyServer server(cfg);
  std::atomic<int> upstream_calls{0};
  server.proxy().set_fetcher(
      [&upstream_calls](const umnet::RetroFetchRequest &) {
        upstream_calls.fetch_add(1);
        umnet::RetroFetchResponse r;
        r.ok = true;
        r.status_code = 200;
        r.content_type = "text/html; charset=utf-8";
        r.body = "<html><title>CNP Live</title><body><p>Hello C64 OS CNP!</p></body></html>";
        return r;
      });

  std::string err;
  ASSERT_TRUE(server.start(&err));
  const uint16_t cnp_port = server.bound_cnp_port();
  ASSERT_TRUE(cnp_port > 0);

  // 1. Abuse: SSRF 127.0.0.1:80 over CNP -> immediate pt_close ('c'), zero upstream calls.
  {
    const std::string wire = make_cnp_frame('o', 1, "127.0.0.1:80");
    const std::string resp = send_tcp_request(cnp_port, wire);
    ASSERT_TRUE(resp.size() >= 2u);
    ASSERT_TRUE(resp[0] == 'c' && static_cast<uint8_t>(resp[1]) == 1u);
    ASSERT_TRUE(upstream_calls.load() == 0);
  }

  // 2. Valid HTTP GET over CNP -> ACK + checksum-valid pt_data + pt_close.
  {
    const std::string wire =
        make_cnp_frame('o', 2, "93.184.216.34:80") +
        make_cnp_frame('d', 2, "GET /index.html HTTP/1.0\r\nHost: 93.184.216.34\r\n\r\n");
    const std::string resp = send_tcp_request(cnp_port, wire);
    ASSERT_TRUE(resp.find("Hello C64 OS CNP!") != std::string::npos);
    ASSERT_TRUE(upstream_calls.load() >= 1);
  }

  server.stop();
}

void test_c_api_lifecycle_and_validation() {
  bs_proxy_options_t opts;
  bs_proxy_default_options(&opts);
  char err[256] = {};

  // Abuse: invalid bind IP and invalid client allow CIDR fail closed.
  opts.bind_address = "999.999.1.1";
  ASSERT_TRUE(bs_proxy_create(&opts, err, sizeof(err)) == nullptr);
  ASSERT_TRUE(err[0] != '\0');

  bs_proxy_default_options(&opts);
  opts.client_allow_csv = "192.168.1.0/99";
  ASSERT_TRUE(bs_proxy_create(&opts, err, sizeof(err)) == nullptr);

  // Valid loopback start with both HTTP + CNP ephemeral ports.
  bs_proxy_default_options(&opts);
  opts.port = 0;
  opts.cnp_enabled = 1;
  opts.cnp_port = 0;
  opts.user_agent = "mobile";
  opts.js_mode = "lite";
  opts.image_mode = "petscii";
  opts.client_allow_csv = "127.0.0.0/8";
  bs_proxy_instance_t *h = bs_proxy_create(&opts, err, sizeof(err));
  ASSERT_TRUE(h != nullptr);
  ASSERT_TRUE(bs_proxy_start(h, err, sizeof(err)) == 1);
  ASSERT_TRUE(bs_proxy_is_running(h) == 1);
  ASSERT_TRUE(bs_proxy_bound_port(h) > 0);
  ASSERT_TRUE(bs_proxy_bound_cnp_port(h) > 0);
  bs_proxy_stop(h);
  ASSERT_TRUE(bs_proxy_is_running(h) == 0);
  bs_proxy_destroy(h);
}

void test_udp_discovery_loopback_and_allowlist() {
  // 1. Live loopback discovery finds HTTP + CNP ports cleanly.
  {
    breadsurf::ServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.cnp_enabled = true;
    cfg.cnp_port = 0;
    cfg.discovery_enabled = true;
    cfg.discovery_port = 0;

    breadsurf::RetroProxyServer server(cfg);
    std::string err;
    ASSERT_TRUE(server.start(&err));
    const uint16_t dport = server.bound_discovery_port();
    ASSERT_TRUE(dport > 0);

    umnet::DiscoveryQueryOptions q;
    q.discovery_port = dport;
    q.timeout_ms = 250;
    q.scan_loopback = true;
    q.scan_lan = false;
    const auto found = umnet::discover_retro_proxies(q);
    ASSERT_TRUE(found.size() == 1u);
    ASSERT_TRUE(found[0].is_same_machine);
    ASSERT_TRUE(found[0].http_port == server.bound_port());
    ASSERT_TRUE(found[0].cnp_port == server.bound_cnp_port());
    server.stop();
  }

  // 2. Abuse: --client-allow excluding 127.0.0.1 silently drops discovery probes.
  {
    breadsurf::ServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.discovery_enabled = true;
    cfg.discovery_port = 0;
    breadsurf::ClientCidr other_lan;
    ASSERT_TRUE(breadsurf::parse_client_cidr("192.168.55.0/24", &other_lan));
    cfg.client_allowlist.push_back(other_lan);

    breadsurf::RetroProxyServer server(cfg);
    std::string err;
    ASSERT_TRUE(server.start(&err));
    const uint16_t dport = server.bound_discovery_port();
    ASSERT_TRUE(dport > 0);

    umnet::DiscoveryQueryOptions q;
    q.discovery_port = dport;
    q.timeout_ms = 120;
    q.scan_loopback = true;
    q.scan_lan = false;
    const auto found = umnet::discover_retro_proxies(q);
    ASSERT_TRUE(found.empty());
    server.stop();
  }
}

} // namespace

int main() {
  RUN_TEST(test_defaults_loopback_only);
  RUN_TEST(test_cli_parsing_valid_and_invalid);
  RUN_TEST(test_client_allowlist_enforcement);
  RUN_TEST(test_ca_bundle_validation_fail_closed);
  RUN_TEST(test_live_tcp_listener_security_and_proxy);
  RUN_TEST(test_cnp_real_tcp_http_and_ssrf);
  RUN_TEST(test_c_api_lifecycle_and_validation);
  RUN_TEST(test_udp_discovery_loopback_and_allowlist);

  std::printf("test_retro_net_proxy: %d passed, %d failed\n",
              g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
