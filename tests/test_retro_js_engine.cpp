/*
 * Retro Net Proxy — Standalone Tier-2 Retro JS Engine Unit & STRIDE Tests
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
#include "umnet/retro_js_engine.hpp"
#include "umnet/retro_net_proxy.hpp"
#include "utils_helpers/util.hpp"

#include <cstdio>
#include <string>
#include <vector>

namespace {

using umnet::DestinationPolicy;
using umnet::RetroImageMode;
using umnet::RetroJsEngine;
using umnet::RetroJsLimits;
using umnet::RetroJsMode;
using umnet::RetroJsResult;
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

void test_js_sandbox_abuse_guards() {
  RetroJsLimits lim;
  lim.max_steps = 2000;
  lim.max_recursion_depth = 16;
  lim.max_string_bytes = 4096;
  lim.max_dom_nodes = 64;

  // 1. Infinite loop aborts cleanly
  {
    const RetroJsResult r = RetroJsEngine::run_document(
        "<html><body><div id=\"out\">Safe</div>"
        "<script>while(true){}</script></body></html>",
        {}, {}, lim);
    ASSERT_TRUE(r.step_limit_hit);
    ASSERT_TRUE(r.html.find("Safe") != std::string::npos);
  }

  // 2. Exponential string doubling bomb aborts without OOM
  {
    const RetroJsResult r = RetroJsEngine::run_document(
        "<html><body><div id=\"out\">OK</div>"
        "<script>var s='aaaaaaaa'; for(var i=0;i<20;i++){ s = s + s; }</script>"
        "</body></html>",
        {}, {}, lim);
    ASSERT_TRUE(r.aborted);
    ASSERT_TRUE(r.html.find("OK") != std::string::npos);
  }

  // 3. Deep recursion bomb aborts without stack overflow
  {
    const RetroJsResult r = RetroJsEngine::run_document(
        "<html><body><p>Alive</p>"
        "<script>function boom(n){ return boom(n+1); } boom(0);</script>"
        "</body></html>",
        {}, {}, lim);
    ASSERT_TRUE(r.aborted);
    ASSERT_TRUE(r.html.find("Alive") != std::string::npos);
  }

  // 4. DOM node bomb capped cleanly
  {
    const RetroJsResult r = RetroJsEngine::run_document(
        "<html><body><div id=\"root\"></div>"
        "<script>var r=document.getElementById('root');"
        "for(var i=0;i<500;i++){ var d=document.createElement('div'); d.textContent='x'; r.appendChild(d); }"
        "</script></body></html>",
        {}, {}, lim);
    ASSERT_TRUE(r.aborted);
    ASSERT_TRUE(r.html.size() < 16384u);
  }
}

void test_js_fetch_ssrf_and_forged_event_token() {
  RetroNetProxy proxy;
  RetroProxyConfig cfg;
  cfg.enabled = true;
  cfg.emulate_unsupported_tags = true;
  cfg.js_mode = RetroJsMode::kLite;
  cfg.restrict_to_c64ermu_only = false;
  proxy.set_config(cfg);

  const DestinationPolicy policy = DestinationPolicy::default_policy();
  const uint32_t pub_ip = 0x5DB8D822u;

  std::vector<std::string> fetched_urls;
  proxy.set_fetcher([&](const umnet::RetroFetchRequest &req) {
    fetched_urls.push_back(req.url);
    umnet::RetroFetchResponse resp;
    resp.ok = true;
    resp.status_code = 200;
    resp.content_type = "text/html";
    resp.body =
        "<html><body><div id=\"msg\">Init</div>"
        "<script>"
        "fetch('http://127.0.0.1/secret').then(r => r.text()).then(t => {"
        "  document.getElementById('msg').textContent = t;"
        "});"
        "location.href = 'http://169.254.169.254/latest/meta-data/';"
        "</script></body></html>";
    return resp;
  });

  const std::string out = proxy.handle_http_request_sync(
      "GET / HTTP/1.0\r\nHost: example.com\r\nUser-Agent: BreadSurf/1.0 (C64)\r\n\r\n",
      pub_ip, policy);
  for (const std::string &u : fetched_urls) {
    ASSERT_TRUE(u.find("127.0.0.1") == std::string::npos);
    ASSERT_TRUE(u.find("169.254.169.254") == std::string::npos);
  }
  ASSERT_TRUE(out.find("Init") != std::string::npos);

  const std::string forged = proxy.handle_http_request_sync(
      "GET /__c64js/0123456789abcdef HTTP/1.0\r\nHost: example.com\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(forged.find("404") != std::string::npos);
}

void test_js_interactive_dom_update_and_event_roundtrip() {
  RetroNetProxy proxy;
  RetroProxyConfig cfg;
  cfg.enabled = true;
  cfg.emulate_unsupported_tags = true;
  cfg.user_agent_mode = RetroUserAgentMode::kMobile;
  cfg.js_mode = RetroJsMode::kLite;
  cfg.image_mode = RetroImageMode::kAscii;
  cfg.restrict_to_c64ermu_only = false;
  proxy.set_config(cfg);

  const DestinationPolicy policy = DestinationPolicy::default_policy();
  const uint32_t pub_ip = 0x5DB8D822u;

  proxy.set_fetcher([&](const umnet::RetroFetchRequest &) {
    umnet::RetroFetchResponse resp;
    resp.ok = true;
    resp.status_code = 200;
    resp.content_type = "text/html";
    resp.body =
        "<html><body>"
        "<div id=\"count\">0</div>"
        "<button id=\"inc\" onclick=\"bump()\">+1</button>"
        "<script>"
        "var n = 1;"
        "document.getElementById('count').textContent = 'Count=' + n;"
        "function bump(){ n = n + 1; document.getElementById('count').textContent = 'Count=' + n; }"
        "</script></body></html>";
    return resp;
  });

  const std::string page1 = proxy.handle_http_request_sync(
      "GET /app HTTP/1.0\r\nHost: example.com\r\nUser-Agent: BreadSurf/1.0 (C64)\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(page1.find("Count=1") != std::string::npos);

  const std::size_t tok_pos = page1.find("/__c64js/");
  ASSERT_TRUE(tok_pos != std::string::npos);
  const std::size_t tok_end = page1.find_first_of("\"' <>", tok_pos);
  const std::string action_path = page1.substr(tok_pos, tok_end - tok_pos);

  const std::string page2 = proxy.handle_http_request_sync(
      "GET " + action_path + " HTTP/1.0\r\nHost: example.com\r\nUser-Agent: BreadSurf/1.0 (C64)\r\n\r\n",
      pub_ip, policy);
  ASSERT_TRUE(page2.find("Count=2") != std::string::npos);
}

} // namespace

int main() {
  g_offline = false;
  RUN_TEST(test_js_sandbox_abuse_guards);
  RUN_TEST(test_js_fetch_ssrf_and_forged_event_token);
  RUN_TEST(test_js_interactive_dom_update_and_event_roundtrip);

  std::printf("test_retro_js_engine: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
