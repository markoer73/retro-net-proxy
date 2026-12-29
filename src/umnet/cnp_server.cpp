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

#include "umnet/cnp_server.hpp"

#include "umnet/ip_address.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace umnet {

namespace {

constexpr std::size_t kHardMaxSockets = 64;

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool is_c64ermu_allowed_host(const std::string &host_lower) {
  return host_lower == "c64ermu.com" || host_lower == "www.c64ermu.com" ||
         host_lower == "c64ermu.online";
}

bool is_valid_hostname_chars(std::string_view host) {
  if (host.empty() || host.size() > 240u) {
    return false;
  }
  for (unsigned char c : host) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':';
    if (!ok) {
      return false;
    }
  }
  return true;
}

uint8_t normalize_type_lower(uint8_t raw, bool *petscii_upper) {
  if (raw >= 0x41u && raw <= 0x5Au) {
    if (petscii_upper) *petscii_upper = true;
    return static_cast<uint8_t>(raw + 0x20u);
  }
  if (petscii_upper) *petscii_upper = false;
  return raw;
}

} // namespace

CnpInterceptMode parse_cnp_intercept_mode(std::string_view token, bool *valid) {
  const std::string low = to_lower_ascii(token);
  if (valid) *valid = true;
  if (low == "off" || low == "none" || low == "false" || low == "0") {
    return CnpInterceptMode::kOff;
  }
  if (low == "local" || low == "local-only" || low == "local_only") {
    return CnpInterceptMode::kLocalOnly;
  }
  if (low == "hybrid" || low == "on" || low == "true" || low == "1") {
    return CnpInterceptMode::kHybrid;
  }
  if (valid) *valid = false;
  return CnpInterceptMode::kOff;
}

const char *cnp_intercept_mode_label(CnpInterceptMode mode) {
  switch (mode) {
    case CnpInterceptMode::kOff:
      return "Off";
    case CnpInterceptMode::kLocalOnly:
      return "Local";
    case CnpInterceptMode::kHybrid:
      return "Hybrid";
  }
  return "Off";
}

const char *cnp_intercept_mode_cfg_value(CnpInterceptMode mode) {
  switch (mode) {
    case CnpInterceptMode::kOff:
      return "off";
    case CnpInterceptMode::kLocalOnly:
      return "local";
    case CnpInterceptMode::kHybrid:
      return "hybrid";
  }
  return "off";
}

bool CnpInterceptConfig::matches(std::string_view host, uint16_t port) const {
  if (mode == CnpInterceptMode::kOff) {
    return false;
  }
  if (cnp_port != 0 && port != cnp_port) {
    bool matched_extra = false;
    for (uint16_t extra : extra_cnp_ports) {
      if (extra != 0 && port == extra) {
        matched_extra = true;
        break;
      }
    }
    if (!matched_extra) {
      return false;
    }
  }
  const std::string low = to_lower_ascii(host);
  for (const std::string &candidate : intercept_hosts) {
    if (to_lower_ascii(candidate) == low) {
      return true;
    }
  }
  return false;
}

CnpSession::CnpSession(CnpConfig config,
                       CnpHttpHandler http_handler,
                       CnpTcpDataHandler tcp_handler)
    : config_(std::move(config)),
      http_handler_(std::move(http_handler)),
      tcp_handler_(std::move(tcp_handler)) {
  if (config_.max_sockets > kHardMaxSockets) {
    config_.max_sockets = kHardMaxSockets;
  }
  cur_payload_.reserve(256);
}

void CnpSession::reset() {
  sockets_.clear();
  out_buf_.clear();
  cur_payload_.clear();
  state_ = ParseState::kType;
}

uint8_t CnpSession::xor_checksum(const uint8_t *data, std::size_t len) {
  uint8_t x = 0u;
  for (std::size_t i = 0; i < len; ++i) {
    x ^= data[i];
  }
  return x;
}

bool CnpSession::parse_open_target(std::string_view raw,
                                   std::string *out_host,
                                   uint16_t *out_port) {
  if (!out_host || !out_port) {
    return false;
  }
  // Trim trailing NUL padding (C64 OS pt_open strings are NUL-terminated).
  while (!raw.empty() && raw.back() == '\0') {
    raw.remove_suffix(1);
  }
  if (raw.empty() || raw.size() > 255u) {
    return false;
  }
  // Reject any embedded NUL or control characters.
  for (unsigned char c : raw) {
    if (c < 0x21u || c >= 0x7Fu) {
      return false;
    }
  }

  const std::size_t colon = raw.rfind(':');
  if (colon == std::string_view::npos || colon == 0 || colon + 1 >= raw.size()) {
    return false;
  }

  std::string_view host = raw.substr(0, colon);
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  if (!is_valid_hostname_chars(host)) {
    return false;
  }

  const std::string_view port_str = raw.substr(colon + 1);
  if (port_str.size() > 5u) {
    return false;
  }
  uint32_t port_val = 0;
  for (char c : port_str) {
    if (c < '0' || c > '9') {
      return false;
    }
    port_val = port_val * 10u + static_cast<uint32_t>(c - '0');
  }
  if (port_val < 1u || port_val > 65535u) {
    return false;
  }

  *out_host = to_lower_ascii(host);
  *out_port = static_cast<uint16_t>(port_val);
  return true;
}

bool CnpSession::validate_destination(const std::string &host,
                                      uint16_t port) const {
  if (config_.offline) {
    return false;
  }
  if (!config_.policy.tcp_allowed(port)) {
    return false;
  }
  if (config_.restrict_to_c64ermu_only && !is_c64ermu_allowed_host(host)) {
    return false;
  }
  if (host == "localhost" || host.ends_with(".localhost") ||
      host.ends_with(".local")) {
    return false;
  }
  if (const auto v4 = Ipv4Address::parse(host)) {
    return config_.policy.address_allows(*v4);
  }
  if (const auto v6 = Ipv6Address::parse(host)) {
    return config_.policy.address_allows(*v6);
  }
  return true;
}

void CnpSession::emit_signal(uint8_t type) {
  if (out_buf_.size() < config_.max_session_out_bytes) {
    out_buf_.push_back(type);
  }
}

void CnpSession::emit_port_ctrl(uint8_t ascii_lower_type,
                                uint8_t port,
                                bool petscii_upper) {
  if (out_buf_.size() + 2u > config_.max_session_out_bytes) {
    return;
  }
  const uint8_t wire_type =
      petscii_upper ? static_cast<uint8_t>(ascii_lower_type - 0x20u)
                    : ascii_lower_type;
  out_buf_.push_back(wire_type);
  out_buf_.push_back(port);
}

void CnpSession::emit_data_stream(uint8_t port,
                                  bool petscii_upper,
                                  std::string_view data) {
  const uint8_t wire_type = petscii_upper ? static_cast<uint8_t>('D')
                                          : static_cast<uint8_t>('d');
  std::size_t off = 0;
  while (off < data.size()) {
    const std::size_t chunk = std::min<std::size_t>(256u, data.size() - off);
    if (out_buf_.size() + 4u + chunk > config_.max_session_out_bytes) {
      break;
    }
    const auto *ptr = reinterpret_cast<const uint8_t *>(data.data() + off);
    const uint8_t dsiz = (chunk == 256u) ? 0u : static_cast<uint8_t>(chunk);
    const uint8_t csum = xor_checksum(ptr, chunk);
    out_buf_.push_back(wire_type);
    out_buf_.push_back(port);
    out_buf_.push_back(dsiz);
    out_buf_.push_back(csum);
    out_buf_.insert(out_buf_.end(), ptr, ptr + chunk);
    off += chunk;
  }
}

void CnpSession::handle_open(uint8_t port,
                             bool petscii_upper,
                             const uint8_t *payload,
                             std::size_t payload_len) {
  std::string host;
  uint16_t target_port = 0;
  const std::string_view raw(reinterpret_cast<const char *>(payload), payload_len);
  if (!parse_open_target(raw, &host, &target_port) ||
      !validate_destination(host, target_port)) {
    emit_port_ctrl('c', port, petscii_upper);
    return;
  }

  // Enforce concurrent socket cap (re-opening an existing port replaces it).
  if (sockets_.find(port) == sockets_.end() &&
      sockets_.size() >= config_.max_sockets) {
    emit_port_ctrl('c', port, petscii_upper);
    return;
  }

  const bool is_http = (target_port == 80u || target_port == 8080u);
  if (is_http && !http_handler_) {
    emit_port_ctrl('c', port, petscii_upper);
    return;
  }
  if (!is_http && !tcp_handler_) {
    emit_port_ctrl('c', port, petscii_upper);
    return;
  }

  VirtualSocket sock;
  sock.host = std::move(host);
  sock.port = target_port;
  sock.petscii_upper = petscii_upper;
  sock.is_http = is_http;
  sockets_[port] = std::move(sock);
  emit_port_ctrl('a', port, petscii_upper);
}

void CnpSession::handle_data(uint8_t port,
                             bool petscii_upper,
                             const uint8_t *payload,
                             std::size_t payload_len) {
  auto it = sockets_.find(port);
  if (it == sockets_.end()) {
    emit_port_ctrl('c', port, petscii_upper);
    return;
  }

  VirtualSocket &sock = it->second;
  if (sock.is_http) {
    if (sock.http_req_buf.size() + payload_len > config_.max_http_request_bytes) {
      const bool p_up = sock.petscii_upper;
      sockets_.erase(it);
      emit_port_ctrl('c', port, p_up);
      return;
    }
    sock.http_req_buf.append(reinterpret_cast<const char *>(payload), payload_len);

    // Dispatch once the full HTTP request header terminator arrives.
    if (sock.http_req_buf.find("\r\n\r\n") != std::string::npos ||
        sock.http_req_buf.find("\n\n") != std::string::npos) {
      const std::string host = sock.host;
      const uint16_t target_port = sock.port;
      const bool p_up = sock.petscii_upper;
      const std::string req = std::move(sock.http_req_buf);
      sockets_.erase(it);

      const std::string resp =
          http_handler_ ? http_handler_(host, target_port, req) : std::string();
      if (!resp.empty()) {
        emit_data_stream(port, p_up, resp);
      }
      emit_port_ctrl('c', port, p_up);
    }
    return;
  }

  if (tcp_handler_) {
    bool close_after = false;
    const std::string reply = tcp_handler_(
        sock.host, sock.port,
        std::string_view(reinterpret_cast<const char *>(payload), payload_len),
        &close_after);
    const bool p_up = sock.petscii_upper;
    if (!reply.empty()) {
      emit_data_stream(port, p_up, reply);
    }
    if (close_after) {
      sockets_.erase(it);
      emit_port_ctrl('c', port, p_up);
    }
  }
}

void CnpSession::handle_close(uint8_t port) {
  sockets_.erase(port);
}

void CnpSession::process_frame(uint8_t type,
                               uint8_t port,
                               const uint8_t *payload,
                               std::size_t payload_len) {
  bool petscii_upper = false;
  const uint8_t low = normalize_type_lower(type, &petscii_upper);
  if (low == 'o') {
    handle_open(port, petscii_upper, payload, payload_len);
  } else if (low == 'd') {
    handle_data(port, petscii_upper, payload, payload_len);
  } else if (low == 'c') {
    handle_close(port);
  }
}

void CnpSession::feed_bytes(const uint8_t *data, std::size_t len) {
  if (!data || len == 0) {
    return;
  }

  for (std::size_t i = 0; i < len; ++i) {
    const uint8_t b = data[i];
    switch (state_) {
      case ParseState::kType: {
        if (b == '+') {
          emit_signal('-');
          break;
        }
        if (b == '-') {
          break;
        }
        bool p_up = false;
        const uint8_t low = normalize_type_lower(b, &p_up);
        if (low == 'o' || low == 'd' || low == 'c' || low == 'a' ||
            low == 'n' || low == 't') {
          cur_type_ = b;
          state_ = ParseState::kPort;
        }
        break;
      }

      case ParseState::kPort: {
        cur_port_ = b;
        bool p_up = false;
        const uint8_t low = normalize_type_lower(cur_type_, &p_up);
        if (low == 'c' || low == 'a' || low == 'n' || low == 't') {
          process_frame(cur_type_, cur_port_, nullptr, 0);
          state_ = ParseState::kType;
        } else {
          state_ = ParseState::kSize;
        }
        break;
      }

      case ParseState::kSize: {
        cur_expected_len_ = (b == 0u) ? 256u : static_cast<std::size_t>(b);
        state_ = ParseState::kChecksum;
        break;
      }

      case ParseState::kChecksum: {
        cur_csum_ = b;
        cur_payload_.clear();
        state_ = ParseState::kPayload;
        break;
      }

      case ParseState::kPayload: {
        cur_payload_.push_back(b);
        if (cur_payload_.size() == cur_expected_len_) {
          bool p_up = false;
          (void)normalize_type_lower(cur_type_, &p_up);
          const uint8_t calc =
              xor_checksum(cur_payload_.data(), cur_payload_.size());
          if (calc != cur_csum_) {
            emit_port_ctrl('n', cur_port_, p_up);
          } else {
            process_frame(cur_type_, cur_port_, cur_payload_.data(),
                          cur_payload_.size());
          }
          cur_payload_.clear();
          state_ = ParseState::kType;
        }
        break;
      }
    }
  }
}

std::vector<uint8_t> CnpSession::take_output() {
  std::vector<uint8_t> out;
  out.swap(out_buf_);
  return out;
}

} // namespace umnet
