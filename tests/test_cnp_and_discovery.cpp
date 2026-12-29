/*
 * Retro Net Proxy — Standalone CNP Protocol & BSRP1 Discovery Unit/STRIDE Tests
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

#include "umnet/cnp_server.hpp"
#include "umnet/proxy_discovery.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define ASSERT_TRUE(cond)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ++g_fail;                                                            \
      return;                                                              \
    }                                                                      \
  } while (0)

#define RUN_TEST(fn)           \
  do {                         \
    const int before = g_fail; \
    fn();                      \
    if (g_fail == before) {    \
      ++g_pass;                \
    }                          \
  } while (0)

std::vector<uint8_t> make_cnp_packet(uint8_t type, uint8_t port,
                                     const std::string &payload) {
  std::vector<uint8_t> out;
  out.push_back(type);
  if (type == '+' || type == '-') return out;
  out.push_back(port);
  if (type == 'c' || type == 'C' || type == 'a' || type == 'A' ||
      type == 'n' || type == 'N' || type == 't' || type == 'T') {
    return out;
  }
  const uint8_t dsiz =
      (payload.size() == 256u) ? 0u : static_cast<uint8_t>(payload.size());
  uint8_t x = 0u;
  for (unsigned char b : payload) x ^= b;
  out.push_back(dsiz);
  out.push_back(x);
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

struct DecodedCnpFrame {
  uint8_t type = 0;
  uint8_t port = 0;
  std::string payload;
  bool checksum_ok = true;
};

std::vector<DecodedCnpFrame> decode_cnp_stream(const std::vector<uint8_t> &raw) {
  std::vector<DecodedCnpFrame> frames;
  std::size_t i = 0;
  while (i < raw.size()) {
    DecodedCnpFrame f;
    f.type = raw[i++];
    if (f.type == '+' || f.type == '-') {
      frames.push_back(f);
      continue;
    }
    if (i >= raw.size()) break;
    f.port = raw[i++];
    if (f.type == 'c' || f.type == 'C' || f.type == 'a' || f.type == 'A' ||
        f.type == 'n' || f.type == 'N' || f.type == 't' || f.type == 'T') {
      frames.push_back(f);
      continue;
    }
    if (i + 2 > raw.size()) break;
    const uint8_t dsiz = raw[i++];
    const uint8_t csum = raw[i++];
    const std::size_t len = (dsiz == 0u) ? 256u : static_cast<std::size_t>(dsiz);
    if (i + len > raw.size()) break;
    f.payload.assign(reinterpret_cast<const char *>(raw.data() + i), len);
    i += len;
    uint8_t x = 0u;
    for (unsigned char b : f.payload) x ^= b;
    f.checksum_ok = (x == csum);
    frames.push_back(std::move(f));
  }
  return frames;
}

void test_cnp_corrupt_checksum_ssrf_and_limits() {
  // 1. Corrupt XOR checksum -> NAK ('n'), zero upstream calls
  {
    umnet::CnpConfig cfg;
    cfg.policy = umnet::DestinationPolicy::default_policy();
    int calls = 0;
    umnet::CnpSession session(
        cfg, [&](const std::string &, uint16_t, const std::string &) {
          ++calls;
          return std::string("HTTP/1.0 200 OK\r\n\r\nOK");
        });
    auto pkt = make_cnp_packet('o', 1, std::string("example.com:80\0", 15));
    pkt[3] ^= 0xFFu;
    session.feed_bytes(pkt.data(), pkt.size());
    const auto frames = decode_cnp_stream(session.take_output());
    ASSERT_TRUE(frames.size() == 1u);
    ASSERT_TRUE(frames[0].type == 'n' && frames[0].port == 1u);
    ASSERT_TRUE(calls == 0);
  }

  // 2. Hostile SSRF / malformed targets -> close ('c'), zero upstream calls
  {
    umnet::CnpConfig cfg;
    cfg.policy = umnet::DestinationPolicy::default_policy();
    int calls = 0;
    umnet::CnpSession session(
        cfg, [&](const std::string &, uint16_t, const std::string &) {
          ++calls;
          return std::string("HTTP/1.0 200 OK\r\n\r\nBAD");
        });
    const std::vector<std::string> bad_targets = {
        "127.0.0.1:80", "192.168.1.1:80", "10.0.0.1:80",
        "169.254.169.254:80", "example.com:0", "evil\r\n.com:80", ":80"};
    uint8_t p = 1;
    for (const auto &t : bad_targets) {
      auto pkt = make_cnp_packet('o', p, t);
      session.feed_bytes(pkt.data(), pkt.size());
      const auto frames = decode_cnp_stream(session.take_output());
      ASSERT_TRUE(frames.size() == 1u && frames[0].type == 'c' && frames[0].port == p);
      ++p;
    }
    ASSERT_TRUE(calls == 0);
  }

  // 3. Offline kill switch + concurrent socket cap
  {
    umnet::CnpConfig off_cfg;
    off_cfg.offline = true;
    umnet::CnpSession off_s(off_cfg, nullptr);
    auto pkt = make_cnp_packet('o', 1, "example.com:80");
    off_s.feed_bytes(pkt.data(), pkt.size());
    const auto frames = decode_cnp_stream(off_s.take_output());
    ASSERT_TRUE(frames.size() == 1u && frames[0].type == 'c');

    umnet::CnpConfig cap_cfg;
    cap_cfg.max_sockets = 2;
    umnet::CnpSession cap_s(
        cap_cfg, [](const std::string &, uint16_t, const std::string &) {
          return std::string("HTTP/1.0 200 OK\r\n\r\nOK");
        });
    for (uint8_t p = 1; p <= 3; ++p) {
      auto op = make_cnp_packet('o', p, "example.com:80");
      cap_s.feed_bytes(op.data(), op.size());
      const auto f = decode_cnp_stream(cap_s.take_output());
      ASSERT_TRUE(f.size() == 1u && f[0].type == (p <= 2 ? 'a' : 'c'));
    }
    ASSERT_TRUE(cap_s.open_socket_count() == 2u);
  }
}

void test_cnp_multiplexed_256byte_chunking() {
  umnet::CnpConfig cfg;
  cfg.policy = umnet::DestinationPolicy::default_policy();
  const std::string big_body(600u, 'Z');
  umnet::CnpSession session(
      cfg, [&](const std::string &, uint16_t, const std::string &) {
        return "HTTP/1.0 200 OK\r\n\r\n" + big_body;
      });

  auto open_p = make_cnp_packet('o', 3, "example.com:80");
  session.feed_bytes(open_p.data(), open_p.size());
  const auto f_open = decode_cnp_stream(session.take_output());
  ASSERT_TRUE(f_open.size() == 1u && f_open[0].type == 'a');

  auto req_p = make_cnp_packet('d', 3, "GET /big HTTP/1.0\r\nHost: example.com\r\n\r\n");
  session.feed_bytes(req_p.data(), req_p.size());
  const auto f_data = decode_cnp_stream(session.take_output());
  std::string joined;
  bool saw_close = false;
  for (const auto &f : f_data) {
    ASSERT_TRUE(f.checksum_ok);
    if (f.type == 'd' && f.port == 3u) joined += f.payload;
    if (f.type == 'c' && f.port == 3u) saw_close = true;
  }
  ASSERT_TRUE(saw_close);
  ASSERT_TRUE(joined.find(big_body) != std::string::npos);
}

void test_bsrp1_discovery_wire_abuse_and_rate_limiter() {
  std::string nonce;
  ASSERT_TRUE(!umnet::parse_discovery_probe("", &nonce));
  ASSERT_TRUE(!umnet::parse_discovery_probe("BSRP1? \r\n", &nonce));
  ASSERT_TRUE(!umnet::parse_discovery_probe("BSRP1? nothex!!", &nonce));
  ASSERT_TRUE(!umnet::parse_discovery_probe(std::string(65, 'A'), &nonce));
  ASSERT_TRUE(umnet::parse_discovery_probe("BSRP1? deadBEEF", &nonce));
  ASSERT_TRUE(nonce == "deadBEEF");

  umnet::DiscoveredRetroProxy out;
  const umnet::Ipv4Address lan = *umnet::Ipv4Address::parse("192.168.1.50");
  const umnet::Ipv4Address meta = *umnet::Ipv4Address::parse("169.254.169.254");
  ASSERT_TRUE(!umnet::parse_discovery_reply(std::string(300, 'X'), lan, "abcd", &out));
  ASSERT_TRUE(!umnet::parse_discovery_reply(
      "BSRP1! v=1 http=8080\r\nEvil: 1", lan, "", &out));
  ASSERT_TRUE(!umnet::parse_discovery_reply(
      "BSRP1! v=1 http=8080 cnp=6400 nonce=wrong", lan, "abcd", &out));
  ASSERT_TRUE(!umnet::parse_discovery_reply(
      "BSRP1! v=1 http=8080 cnp=6400 nonce=abcd", meta, "abcd", &out));

  // Authentic recvfrom IP must override any spoofed ip= field in payload
  ASSERT_TRUE(umnet::parse_discovery_reply(
      "BSRP1! v=1 ip=10.0.0.1 http=8080 cnp=6400 caps=https,cnp name=Host nonce=abcd",
      lan, "abcd", &out));
  ASSERT_TRUE(out.ip.to_string() == "192.168.1.50");
  ASSERT_TRUE(!out.is_same_machine && out.http_port == 8080 && out.cnp_port == 6400);

  // Format sanitizes control chars / markup and enforces 8/s rate limit
  umnet::DiscoveryAnnouncement ann;
  ann.http_port = 8080;
  ann.cnp_port = 6400;
  ann.https_upgrade = true;
  ann.js_lite = true;
  ann.images_enabled = true;
  ann.name = "My\r\nBad/<script>";
  const std::string reply = umnet::format_discovery_reply(ann, "1a2b3c4d");
  ASSERT_TRUE(reply.size() <= umnet::kMaxDiscoveryReplyBytes);
  ASSERT_TRUE(reply.find('\r') == std::string::npos);
  ASSERT_TRUE(reply.find('<') == std::string::npos);

  umnet::DiscoveryRateLimiter limiter;
  int allowed = 0;
  for (int i = 0; i < 20; ++i) {
    if (limiter.allow(1000)) ++allowed;
  }
  ASSERT_TRUE(allowed == 8);
  ASSERT_TRUE(limiter.allow(2000));

  // Offline discovery returns empty with zero traffic
  umnet::DiscoveryQueryOptions q;
  q.offline = true;
  q.timeout_ms = 50;
  ASSERT_TRUE(umnet::discover_retro_proxies(q).empty());
}

} // namespace

int main() {
  RUN_TEST(test_cnp_corrupt_checksum_ssrf_and_limits);
  RUN_TEST(test_cnp_multiplexed_256byte_chunking);
  RUN_TEST(test_bsrp1_discovery_wire_abuse_and_rate_limiter);

  std::printf("test_cnp_and_discovery: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
