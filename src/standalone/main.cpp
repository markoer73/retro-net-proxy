/*
 * Retro Net Proxy — Standalone Multi-Protocol Proxy (HTTP/HTTPS, TCP, UDP, CNP)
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
 * @file main.cpp
 * @brief Standalone CLI entrypoint for Retro Net Proxy.
 */

#include "networking/http_client.hpp"
#include "standalone/proxy_server.hpp"
#include "utils_helpers/util.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <string>
#include <thread>

namespace {
std::atomic<bool> g_stop_requested{false};

void on_signal(int) {
  g_stop_requested.store(true, std::memory_order_relaxed);
}
} // namespace

int main(int argc, char **argv) {
  breadsurf::ServerConfig config;
  std::string err;
  if (!breadsurf::parse_cli_args(argc, argv, &config, &err)) {
    std::fprintf(stderr, "Error: %s\n\n%s", err.c_str(),
                 breadsurf::format_cli_usage(argc > 0 ? argv[0] : "retro-net-proxy").c_str());
    return 2;
  }
  if (config.show_help) {
    std::fputs(breadsurf::format_cli_usage(argc > 0 ? argv[0] : "retro-net-proxy").c_str(),
               stdout);
    return 0;
  }
  if (config.show_version) {
    std::puts("Retro Net Proxy 1.0.0 (c64ermu-aligned)");
    return 0;
  }

  g_retro_proxy_verbose.store(config.verbose, std::memory_order_relaxed);
  c64ermu::networking::http::Client::set_global_insecure_ssl(config.insecure_ssl);
  if (!config.ca_bundle_path.empty()) {
    std::string ca_err;
    if (!c64ermu::networking::http::Client::validate_ca_bundle_file(
            config.ca_bundle_path, &ca_err)) {
      std::fprintf(stderr, "Error: invalid --cacert '%s': %s\n",
                   config.ca_bundle_path.c_str(), ca_err.c_str());
      return 2;
    }
    c64ermu::networking::http::Client::set_global_ca_bundle_path(config.ca_bundle_path);
  }

  if (!breadsurf::is_loopback_bind(config.bind_address)) {
    std::fprintf(stderr,
                 "WARNING: Binding non-loopback address '%s:%u'. "
                 "Use --client-allow <cidr> to restrict which LAN devices may use this proxy.\n",
                 config.bind_address.c_str(), static_cast<unsigned>(config.port));
  }
  if (config.insecure_ssl) {
    std::fprintf(stderr,
                 "WARNING: TLS certificate verification is DISABLED (-k/--insecure) "
                 "for this session only.\n");
  }

  breadsurf::RetroProxyServer server(config);
  if (!server.start(&err)) {
    std::fprintf(stderr, "Error: failed to start proxy on %s:%u: %s\n",
                 config.bind_address.c_str(), static_cast<unsigned>(config.port),
                 err.c_str());
    return 1;
  }

  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);
#if defined(SIGPIPE)
  std::signal(SIGPIPE, SIG_IGN);
#endif

  std::fprintf(stdout,
               "Retro Net Proxy listening on %s:%u "
               "(https-upgrade=%s, emulate-tags=%s, images=%s, mode=%s, cnp=%s:%u, discover=udp:%u)\n",
               config.bind_address.c_str(),
               static_cast<unsigned>(server.bound_port()),
               config.proxy_cfg.https_upgrade ? "on" : "off",
               config.proxy_cfg.emulate_unsupported_tags ? "on" : "off",
               config.proxy_cfg.images_enabled ? "on" : "off",
               umnet::retro_image_mode_cfg_value(config.proxy_cfg.image_mode),
               config.cnp_enabled ? "on" : "off",
               static_cast<unsigned>(server.bound_cnp_port()),
               static_cast<unsigned>(server.bound_discovery_port()));
  std::fflush(stdout);

  while (!g_stop_requested.load(std::memory_order_relaxed)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }

  std::fprintf(stdout, "\nShutting down Retro Net Proxy...\n");
  server.stop();
  return 0;
}
