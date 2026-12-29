/*
 * Retro Net Proxy — Standalone Proxy Engine Unit & STRIDE Security Tests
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

#include "umnet/destination_policy.hpp"
#include "umnet/retro_net_proxy.hpp"
#include "utils_helpers/util.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using umnet::DestinationPolicy;
using umnet::RetroFetchRequest;
using umnet::RetroFetchResponse;
using umnet::RetroImageMode;
using umnet::RetroNetProxy;
using umnet::RetroProxyConfig;
using umnet::RetroUserAgentMode;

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

std::vector<uint8_t> make_bmp_2x2(uint8_t r, uint8_t g, uint8_t b) {
  std::vector<uint8_t> buf(54 + 16, 0);
  buf[0] = 'B';
  buf[1] = 'M';
  buf[2] = static_cast<uint8_t>(buf.size());
  buf[10] = 54;
  buf[14] = 40;
  buf[18] = 2;
  buf[22] = 2;
  buf[26] = 1;
  buf[28] = 24;
  for (int y = 0; y < 2; ++y) {
    for (int x = 0; x < 2; ++x) {
      const std::size_t off = 54 + static_cast<std::size_t>(y * 8 + x * 3);
      buf[off + 0] = b;
      buf[off + 1] = g;
      buf[off + 2] = r;
    }
  }
  return buf;
}

void configure_proxy(RetroNetProxy *proxy) {
  RetroProxyConfig cfg;
  cfg.enabled = true;
  cfg.https_upgrade = true;
  cfg.emulate_unsupported_tags = true;
  cfg.images_enabled = true;
  cfg.image_mode = RetroImageMode::kAscii;
  cfg.restrict_to_c64ermu_only = false;
  proxy->set_config(cfg);
}

void test_ssrf_redirects_and_forged_tokens() {
  RetroNetProxy proxy;
  configure_proxy(&proxy);
  RetroProxyConfig cfg = proxy.config();
  cfg.https_upgrade = false;
  proxy.set_config(cfg);
  const DestinationPolicy policy = DestinationPolicy::default_policy();
  const uint32_t pub_ip = 0x5DB8D822u; // 93.184.216.34
  int upstream_calls = 0;
  proxy.set_fetcher([&](const RetroFetchRequest &req) {
    ++upstream_calls;
    RetroFetchResponse resp;
    resp.ok = true;
    if (req.url.find("/redir-loopback") != std::string::npos) {
      resp.status_code = 302;
      resp.location = "http://127.0.0.1/admin";
      return resp;
    }
    if (req.url.find("/redir-loop") != std::string::npos) {
      resp.status_code = 302;
      resp.location = "https://example.com/redir-loop";
      return resp;
    }
    resp.status_code = 200;
    resp.content_type = "text/html";
    resp.body = "<html><body>OK</body></html>";
    return resp;
  });

  // 1. Direct loopback / metadata SSRF blocked with zero upstream calls
  const std::string ssrf1 = proxy.handle_http_request_sync(
      "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n", 0x7F000001u, policy);
  ASSERT_TRUE(ssrf1.find("403") != std::string::npos);
  const std::string ssrf2 = proxy.handle_http_request_sync(
      "GET /latest/meta-data/ HTTP/1.0\r\nHost: 169.254.169.254\r\n\r\n",
      0xA9FEA9FEu, policy);
  ASSERT_TRUE(ssrf2.find("403") != std::string::npos);
  ASSERT_TRUE(upstream_calls == 0);

  // 2. Redirect to loopback blocked
  const std::string redir_ssrf = proxy.handle_http_request_sync(
      "GET /redir-loopback HTTP/1.0\r\nHost: example.com\r\n\r\n", pub_ip, policy);
  ASSERT_TRUE(redir_ssrf.find("403") != std::string::npos);

  // 3. Redirect loop capped cleanly (never hangs)
  const int before_loop = upstream_calls;
  const std::string redir_loop = proxy.handle_http_request_sync(
      "GET /redir-loop HTTP/1.0\r\nHost: example.com\r\n\r\n", pub_ip, policy);
  ASSERT_TRUE(upstream_calls - before_loop <= 6);
  ASSERT_TRUE(redir_loop.find("502") != std::string::npos ||
              redir_loop.find("302") != std::string::npos);

  // 4. Forged /__c64img/<token> fails closed with 404
  const std::string forged = proxy.handle_http_request_sync(
      "GET /__c64img/deadbeefdeadbeef HTTP/1.0\r\nHost: example.com\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(forged.find("404") != std::string::npos);
}

void test_html_simplification_mobile_ua_and_tier1_hydration() {
  RetroNetProxy proxy;
  configure_proxy(&proxy);
  RetroProxyConfig cfg = proxy.config();
  cfg.user_agent_mode = RetroUserAgentMode::kMobile;
  cfg.js_mode = umnet::RetroJsMode::kOff;
  proxy.set_config(cfg);

  const DestinationPolicy policy = DestinationPolicy::default_policy();
  const uint32_t pub_ip = 0x5DB8D822u;
  std::string seen_ua;
  proxy.set_fetcher([&](const RetroFetchRequest &req) {
    seen_ua = req.user_agent;
    RetroFetchResponse resp;
    resp.ok = true;
    resp.status_code = 200;
    resp.content_type = "text/html; charset=utf-8";
    resp.body =
        "<html><head><title>News</title>"
        "<script type=\"application/ld+json\">"
        "{\"@type\":\"NewsArticle\",\"headline\":\"C64 Live\",\"description\":\"Standalone proxy works\"}"
        "</script>"
        "<script id=\"__NEXT_DATA__\" type=\"application/json\">"
        "{\"props\":{\"pageProps\":{\"title\":\"<script>pwn()<\\/script>Hydrated Headline\","
        "\"link\":\"javascript:bad()\"}}}"
        "</script>"
        "<script>alert('xss')</script></head>"
        "<body><div id=\"__next\"></div></body></html>";
    return resp;
  });

  const std::string out = proxy.handle_http_request_sync(
      "GET /news HTTP/1.0\r\nHost: example.com\r\n"
      "User-Agent: BreadSurf/1.0 (C64)\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(out.find("200 OK") != std::string::npos);
  ASSERT_TRUE(out.find("X-C64ermu-Upstream-Scheme: https") != std::string::npos);
  ASSERT_TRUE(out.find("alert('xss')") == std::string::npos);
  ASSERT_TRUE(out.find("<script>pwn") == std::string::npos);
  ASSERT_TRUE(out.find("javascript:bad") == std::string::npos);
  ASSERT_TRUE(out.find("C64 Live") != std::string::npos);
  ASSERT_TRUE(out.find("Hydrated Headline") != std::string::npos);
  ASSERT_TRUE(out.find("Standalone proxy works") != std::string::npos);
  ASSERT_TRUE(seen_ua.find("Mobile") != std::string::npos);

  // Abuse: CRLF in X-BS-UA must not inject headers or switch maliciously
  const std::string crlf_out = proxy.handle_http_request_sync(
      "GET /news HTTP/1.0\r\nHost: example.com\r\n"
      "X-BS-UA: mobile\r\nInjected: yes\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(crlf_out.find("200 OK") != std::string::npos);
  ASSERT_TRUE(seen_ua.find('\r') == std::string::npos);
  ASSERT_TRUE(seen_ua.find('\n') == std::string::npos);
}

void test_image_decoding_and_c64_vdc_encoders_and_abuse_guards() {
  // 1. Dimension bomb (> 4096x4096 BMP) must be rejected cleanly
  std::vector<uint8_t> bomb(64, 0);
  bomb[0] = 'B';
  bomb[1] = 'M';
  bomb[10] = 54;
  bomb[14] = 40;
  bomb[18] = 0x00;
  bomb[19] = 0x40; // width = 16384
  bomb[22] = 0x00;
  bomb[23] = 0x40; // height = 16384
  bomb[26] = 1;
  bomb[28] = 24;
  umnet::DecodedRetroImage rgba;
  ASSERT_TRUE(!RetroNetProxy::decode_image_to_rgba(
      bomb.data(), bomb.size(), "image/bmp", &rgba));

  // 2. Valid 2x2 BMP decodes and encodes to exact Koala (10003B), HiRes (9000B),
  //    Sprite (64B), VDC 640x200 (18006B), and VDC 640x400 interlaced (36006B)
  const auto bmp = make_bmp_2x2(255, 255, 255);
  ASSERT_TRUE(RetroNetProxy::decode_image_to_rgba(
      bmp.data(), bmp.size(), "image/bmp", &rgba));
  ASSERT_TRUE(rgba.width == 2 && rgba.height == 2);

  std::vector<uint8_t> koala;
  ASSERT_TRUE(RetroNetProxy::encode_image_to_koala(rgba, &koala));
  ASSERT_TRUE(koala.size() == 10003u);

  std::vector<uint8_t> hires;
  ASSERT_TRUE(RetroNetProxy::encode_image_to_hires(rgba, &hires));
  ASSERT_TRUE(hires.size() == 9000u);

  std::vector<uint8_t> spr;
  ASSERT_TRUE(RetroNetProxy::encode_image_to_sprite(rgba, &spr));
  ASSERT_TRUE(spr.size() == 64u);

  std::vector<uint8_t> vdc200;
  ASSERT_TRUE(RetroNetProxy::encode_image_to_vdc(rgba, false, &vdc200));
  ASSERT_TRUE(vdc200.size() == 18006u);

  std::vector<uint8_t> vdc400;
  ASSERT_TRUE(RetroNetProxy::encode_image_to_vdc(rgba, true, &vdc400));
  ASSERT_TRUE(vdc400.size() == 36006u);

  // 3. Abuse: empty RGBA input rejected fail-closed
  umnet::DecodedRetroImage empty_img;
  ASSERT_TRUE(!RetroNetProxy::encode_image_to_koala(empty_img, &koala));
  ASSERT_TRUE(!RetroNetProxy::encode_image_to_vdc(empty_img, false, &vdc200));
}

void test_cookie_sanitization_and_cross_host_leak_guard() {
  RetroNetProxy proxy;
  configure_proxy(&proxy);
  const DestinationPolicy policy = DestinationPolicy::default_policy();
  const uint32_t pub_ip = 0x5DB8D822u;
  std::string second_host_cookie;

  proxy.set_fetcher([&](const RetroFetchRequest &req) {
    RetroFetchResponse resp;
    resp.ok = true;
    if (req.host == "a.example") {
      resp.status_code = 302;
      resp.location = "https://b.example/target";
      return resp;
    }
    second_host_cookie = req.cookie;
    resp.status_code = 200;
    resp.content_type = "text/plain";
    resp.body = "Reached B";
    return resp;
  });

  const std::string out = proxy.handle_http_request_sync(
      "GET /start HTTP/1.0\r\nHost: a.example\r\nCookie: sid=secret123\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(out.find("Reached B") != std::string::npos);
  ASSERT_TRUE(second_host_cookie.empty());
}

} // namespace

int main() {
  g_offline = false;
  RUN_TEST(test_ssrf_redirects_and_forged_tokens);
  RUN_TEST(test_html_simplification_mobile_ua_and_tier1_hydration);
  RUN_TEST(test_image_decoding_and_c64_vdc_encoders_and_abuse_guards);
  RUN_TEST(test_cookie_sanitization_and_cross_host_leak_guard);

  std::printf("test_proxy_engine: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
