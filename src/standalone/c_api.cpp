/*
 * BreadSurf Standalone RetroNetProxy — C ABI Bridge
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

#include "standalone/c_api.h"

#include "networking/http_client.hpp"
#include "standalone/proxy_server.hpp"
#include "utils_helpers/util.hpp"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

struct bs_proxy_instance {
  std::unique_ptr<breadsurf::RetroProxyServer> server;
};

namespace {

void write_err(char *buf, size_t len, const std::string &msg) {
  if (!buf || len == 0) {
    return;
  }
  const size_t n = msg.size() < (len - 1) ? msg.size() : (len - 1);
  if (n > 0) {
    std::memcpy(buf, msg.data(), n);
  }
  buf[n] = '\0';
}

std::string_view trim_ws(std::string_view sv) {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

} // namespace

extern "C" {

void bs_proxy_default_options(bs_proxy_options_t *out) {
  if (!out) {
    return;
  }
  std::memset(out, 0, sizeof(*out));
  out->bind_address = "127.0.0.1";
  out->port = 8080;
  out->cnp_enabled = 0;
  out->cnp_port = 6400;
  out->client_allow_csv = "";
  out->https_upgrade = 1;
  out->emulate_tags = 1;
  out->images_enabled = 1;
  out->image_mode = "ascii";
  out->image_width = "auto";
  out->user_agent = "breadsurf";
  out->js_mode = "lite";
  out->ca_bundle_path = "";
  out->verbose = 0;
}

bs_proxy_instance_t *bs_proxy_create(const bs_proxy_options_t *opts,
                                     char *err_buf, size_t err_buf_len) {
  write_err(err_buf, err_buf_len, "");
  if (!opts) {
    write_err(err_buf, err_buf_len, "Null options");
    return nullptr;
  }

  breadsurf::ServerConfig cfg;
  const std::string bind = (opts->bind_address && opts->bind_address[0] != '\0')
                               ? std::string(opts->bind_address)
                               : std::string("127.0.0.1");
  if (!umnet::Ipv4Address::parse(bind).has_value()) {
    write_err(err_buf, err_buf_len, "Invalid IPv4 bind address: " + bind);
    return nullptr;
  }
  cfg.bind_address = bind;
  cfg.port = opts->port;
  cfg.cnp_enabled = (opts->cnp_enabled != 0);
  cfg.cnp_port = opts->cnp_port;
  cfg.verbose = (opts->verbose != 0);
  cfg.proxy_cfg.enabled = true;
  cfg.proxy_cfg.https_upgrade = (opts->https_upgrade != 0);
  cfg.proxy_cfg.emulate_unsupported_tags = (opts->emulate_tags != 0);
  cfg.proxy_cfg.images_enabled = (opts->images_enabled != 0);

  if (opts->image_mode && opts->image_mode[0] != '\0') {
    bool ok = false;
    cfg.proxy_cfg.image_mode = umnet::parse_retro_image_mode(opts->image_mode, &ok);
    if (!ok) {
      write_err(err_buf, err_buf_len, std::string("Invalid image_mode: ") + opts->image_mode);
      return nullptr;
    }
  }
  if (opts->image_width && opts->image_width[0] != '\0') {
    bool ok = false;
    cfg.proxy_cfg.image_width_cols = umnet::parse_retro_image_width(opts->image_width, &ok);
    if (!ok) {
      write_err(err_buf, err_buf_len, std::string("Invalid image_width: ") + opts->image_width);
      return nullptr;
    }
  }
  if (opts->user_agent && opts->user_agent[0] != '\0') {
    bool ok = false;
    cfg.proxy_cfg.user_agent_mode = umnet::parse_retro_user_agent_mode(opts->user_agent, &ok);
    if (!ok) {
      write_err(err_buf, err_buf_len, std::string("Invalid user_agent: ") + opts->user_agent);
      return nullptr;
    }
  }
  if (opts->js_mode && opts->js_mode[0] != '\0') {
    bool ok = false;
    cfg.proxy_cfg.js_mode = umnet::parse_retro_js_mode(opts->js_mode, &ok);
    if (!ok) {
      write_err(err_buf, err_buf_len, std::string("Invalid js_mode: ") + opts->js_mode);
      return nullptr;
    }
  }
  if (opts->client_allow_csv && opts->client_allow_csv[0] != '\0') {
    std::string_view rem(opts->client_allow_csv);
    while (!rem.empty()) {
      const size_t comma = rem.find(',');
      const std::string_view part =
          trim_ws(comma == std::string_view::npos ? rem : rem.substr(0, comma));
      if (!part.empty()) {
        breadsurf::ClientCidr cidr;
        if (!breadsurf::parse_client_cidr(part, &cidr)) {
          write_err(err_buf, err_buf_len, "Invalid client allow CIDR: " + std::string(part));
          return nullptr;
        }
        cfg.client_allowlist.push_back(cidr);
      }
      if (comma == std::string_view::npos) {
        break;
      }
      rem.remove_prefix(comma + 1);
    }
  }
  if (opts->ca_bundle_path && opts->ca_bundle_path[0] != '\0') {
    std::string ca_err;
    if (!c64ermu::networking::http::Client::validate_ca_bundle_file(
            opts->ca_bundle_path, &ca_err)) {
      write_err(err_buf, err_buf_len, "Invalid CA bundle: " + ca_err);
      return nullptr;
    }
    c64ermu::networking::http::Client::set_global_ca_bundle_path(opts->ca_bundle_path);
  } else {
    c64ermu::networking::http::Client::set_global_ca_bundle_path("");
  }

  g_retro_proxy_verbose.store(cfg.verbose, std::memory_order_relaxed);
  auto *inst = new bs_proxy_instance();
  inst->server = std::make_unique<breadsurf::RetroProxyServer>(std::move(cfg));
  return inst;
}

int bs_proxy_start(bs_proxy_instance_t *handle, char *err_buf, size_t err_buf_len) {
  write_err(err_buf, err_buf_len, "");
  if (!handle || !handle->server) {
    write_err(err_buf, err_buf_len, "Null proxy handle");
    return 0;
  }
  std::string err;
  if (!handle->server->start(&err)) {
    write_err(err_buf, err_buf_len, err);
    return 0;
  }
  return 1;
}

void bs_proxy_stop(bs_proxy_instance_t *handle) {
  if (handle && handle->server) {
    handle->server->stop();
  }
}

void bs_proxy_destroy(bs_proxy_instance_t *handle) {
  if (handle) {
    if (handle->server) {
      handle->server->stop();
    }
    delete handle;
  }
}

int bs_proxy_is_running(const bs_proxy_instance_t *handle) {
  return (handle && handle->server && handle->server->is_running()) ? 1 : 0;
}

uint16_t bs_proxy_bound_port(const bs_proxy_instance_t *handle) {
  return (handle && handle->server) ? handle->server->bound_port() : 0;
}

uint16_t bs_proxy_bound_cnp_port(const bs_proxy_instance_t *handle) {
  return (handle && handle->server) ? handle->server->bound_cnp_port() : 0;
}

} // extern "C"
