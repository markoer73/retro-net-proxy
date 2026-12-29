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
 * @file http_client.hpp
 * @brief Standalone TLS CA and insecure-mode shim for c64ermu's canonical
 *        umnet::RetroNetProxy without requiring emulator networking headers.
 */

#ifndef C64ERMU_NETWORKING_HTTP_CLIENT_HPP
#define C64ERMU_NETWORKING_HTTP_CLIENT_HPP

#include <string>

namespace c64ermu::networking::http {

class Client {
 public:
  /** @brief Enable or disable diagnostic TLS verification bypass (off by default). */
  static void set_global_insecure_ssl(bool insecure);

  /** @brief Configure an explicit PEM CA certificate bundle path. */
  static void set_global_ca_bundle_path(std::string path);

  /** @brief Return effective insecure-SSL flag (always false when strict_tls is true). */
  static bool is_effective_insecure_ssl(bool strict_tls = false);

  /** @brief Validate a regular bounded PEM CA bundle file (<= 4 MiB). */
  static bool validate_ca_bundle_file(const std::string &path,
                                      std::string *error_out = nullptr);

  /** @brief Apply configured CA bundle (if any) to a CURL easy handle. */
  static bool apply_tls_ca_to_curl(void *curl_handle,
                                   bool strict_tls = false,
                                   const std::string &explicit_ca_path = {});
};

} // namespace c64ermu::networking::http

#endif // C64ERMU_NETWORKING_HTTP_CLIENT_HPP
