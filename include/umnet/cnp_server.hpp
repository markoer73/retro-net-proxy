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
 * @file cnp_server.hpp
 * @brief Clean-room Apache 2.0 Commodore Network Protocol (CNP) server and
 *        configurable interception engine shared by c64ermu, standalone
 *        BreadSurf RetroNetProxy, and the BreadSurf All-in-One Cartridge.
 *
 * Implements the public 4-byte-header CNP framing (`cp_type`, `cp_port`,
 * `cp_dsiz`, `cp_csum`, `cp_data[1..256]`) for multiplexed outbound TCP
 * virtual sockets (up to 256 logical port IDs across Fast App Switching
 * banks). HTTP sockets route seamlessly through umnet::RetroNetProxy
 * (honoring HTTPS upgrade, Mobile UA, JS, and retro image settings), while
 * non-HTTP TCP sockets are gated strictly by umnet::DestinationPolicy.
 */

#ifndef C64ERMU_UMNET_CNP_SERVER_HPP
#define C64ERMU_UMNET_CNP_SERVER_HPP

#include "umnet/destination_policy.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace umnet {

/** @brief User-configurable CNP interception policy for c64ermu / Cartridge. */
enum class CnpInterceptMode : int {
  kOff = 0,       ///< Do not intercept CNP connections.
  kLocalOnly = 1, ///< Terminate configured CNP endpoints locally (zero cloud).
  kHybrid = 2,    ///< Local HTTP via RetroNetProxy + policy-gated TCP passthrough.
};

/** @brief Parse a CLI/CFG token into CnpInterceptMode ("off"/"local"/"hybrid"). */
CnpInterceptMode parse_cnp_intercept_mode(std::string_view token,
                                          bool *valid = nullptr);

/** @brief Return canonical UI label ("Off", "Local", "Hybrid"). */
const char *cnp_intercept_mode_label(CnpInterceptMode mode);

/** @brief Return canonical CLI/CFG token ("off", "local", "hybrid"). */
const char *cnp_intercept_mode_cfg_value(CnpInterceptMode mode);

/** @brief Configuration controlling transparent CNP dial interception. */
struct CnpInterceptConfig {
  CnpInterceptMode mode = CnpInterceptMode::kOff;
  /** Primary CNP TCP port to match when intercepting (0 = match any port).
   *  C64 OS's Network utility defaults to services.c64os.com:6400. */
  uint16_t cnp_port = 6400;
  /** Secondary CNP TCP ports also matched when cnp_port != 0 (e.g. 6401). */
  std::vector<uint16_t> extra_cnp_ports = {6401};
  /** Lowercase hostnames/IPs eligible for local CNP interception. */
  std::vector<std::string> intercept_hosts = {
      "services.c64os.com",
      "cnp.local",
      "10.0.2.2",
  };
  /** Check whether a dial target matches this interception configuration. */
  bool matches(std::string_view host, uint16_t port) const;
};

/** @brief Runtime configuration & hard security bounds for umnet::CnpSession. */
struct CnpConfig {
  DestinationPolicy policy = DestinationPolicy::default_policy();
  /** When true, every pt_open fails closed with zero upstream traffic. */
  bool offline = false;
  /** Restrict destinations strictly to c64ermu.com/c64ermu.online (App Store). */
  bool restrict_to_c64ermu_only = false;
  /** Maximum concurrent virtual sockets per CNP session (hard-capped at 64). */
  std::size_t max_sockets = 16;
  /** Maximum buffered HTTP request bytes per virtual socket before abort. */
  std::size_t max_http_request_bytes = 8192;
  /** Maximum buffered outbound bytes per session before backpressure drop. */
  std::size_t max_session_out_bytes = 262144;
};

/**
 * @brief Pluggable HTTP handler invoked for port-80 / HTTP virtual sockets.
 *
 * Signature: `(host, port, raw_http_request) -> raw_http_response`.
 * In production, wired directly to umnet::RetroNetProxy::handle_http_request_sync().
 */
using CnpHttpHandler = std::function<std::string(
    const std::string &host, uint16_t port, const std::string &raw_request)>;

/**
 * @brief Pluggable non-HTTP TCP stream handler (optional, e.g. Telnet/Gopher).
 *
 * Signature: `(host, port, inbound_chunk) -> outbound_chunk_or_empty`.
 */
using CnpTcpDataHandler = std::function<std::string(
    const std::string &host, uint16_t port, std::string_view chunk, bool *close_socket)>;

/**
 * @brief Stateful, transport-agnostic Commodore Network Protocol (CNP) session.
 *
 * Feed raw bytes from a virtual modem, TCP listener, or cartridge FIFO via
 * feed_bytes() and drain encoded CNP reply frames via take_output().
 */
class CnpSession {
 public:
  /**
   * @brief Construct a CNP session with policy bounds and upstream handlers.
   *
   * @param config Security policy and resource limits.
   * @param http_handler Handler for HTTP virtual sockets (may be null -> fail closed).
   * @param tcp_handler Optional handler for non-HTTP TCP virtual sockets.
   */
  explicit CnpSession(CnpConfig config,
                      CnpHttpHandler http_handler = nullptr,
                      CnpTcpDataHandler tcp_handler = nullptr);

  /**
   * @brief Feed incoming raw CNP stream bytes from the Commodore client.
   *
   * @param data Pointer to incoming bytes.
   * @param len Byte count.
   */
  void feed_bytes(const uint8_t *data, std::size_t len);

  /**
   * @brief Drain all pending encoded CNP reply bytes for transmission to the client.
   *
   * @return Outbound byte stream (clears the internal queue).
   */
  std::vector<uint8_t> take_output();

  /** @brief True when reply bytes are waiting to be sent to the client. */
  bool has_output() const { return !out_buf_.empty(); }

  /** @brief Return the number of currently open virtual CNP sockets. */
  std::size_t open_socket_count() const { return sockets_.size(); }

  /** @brief Close all open virtual sockets and reset parser state. */
  void reset();

  /** @brief Compute 8-bit XOR checksum over payload bytes. */
  static uint8_t xor_checksum(const uint8_t *data, std::size_t len);

  /**
   * @brief Parse and validate a CNP pt_open destination string ("host:port").
   *
   * Rejects control chars, whitespace, empty host, and out-of-range ports.
   */
  static bool parse_open_target(std::string_view raw,
                                std::string *out_host,
                                uint16_t *out_port);

 private:
  enum class ParseState {
    kType,
    kPort,
    kSize,
    kChecksum,
    kPayload,
  };

  struct VirtualSocket {
    std::string host;
    uint16_t port = 0;
    bool petscii_upper = false;
    bool is_http = false;
    std::string http_req_buf;
  };

  void process_frame(uint8_t type, uint8_t port,
                     const uint8_t *payload, std::size_t payload_len);
  void handle_open(uint8_t port, bool petscii_upper,
                   const uint8_t *payload, std::size_t payload_len);
  void handle_data(uint8_t port, bool petscii_upper,
                   const uint8_t *payload, std::size_t payload_len);
  void handle_close(uint8_t port);

  bool validate_destination(const std::string &host, uint16_t port) const;
  void emit_signal(uint8_t type);
  void emit_port_ctrl(uint8_t ascii_lower_type, uint8_t port, bool petscii_upper);
  void emit_data_stream(uint8_t port, bool petscii_upper, std::string_view data);

  CnpConfig config_;
  CnpHttpHandler http_handler_;
  CnpTcpDataHandler tcp_handler_;

  ParseState state_ = ParseState::kType;
  uint8_t cur_type_ = 0;
  uint8_t cur_port_ = 0;
  uint8_t cur_csum_ = 0;
  std::size_t cur_expected_len_ = 0;
  std::vector<uint8_t> cur_payload_;

  std::unordered_map<uint8_t, VirtualSocket> sockets_;
  std::vector<uint8_t> out_buf_;
};

} // namespace umnet

#endif // C64ERMU_UMNET_CNP_SERVER_HPP
