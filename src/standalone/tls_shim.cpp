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
 * @file tls_shim.cpp
 * @brief Standalone TLS CA bundle validation and libcurl configuration shim.
 */

#include "networking/http_client.hpp"
#include "utils_helpers/util.hpp"

#include <curl/curl.h>

#include <filesystem>
#include <fstream>
#include <mutex>

std::atomic<bool> g_offline{false};
std::atomic<bool> g_retro_proxy_verbose{false};

namespace c64ermu::networking::http {

namespace {
std::atomic<bool> g_insecure_ssl{false};
std::mutex g_ca_mutex;
std::string g_ca_bundle_path;
constexpr std::uintmax_t kMaxCaBundleBytes = 4u * 1024u * 1024u;
} // namespace

void Client::set_global_insecure_ssl(bool insecure) {
  g_insecure_ssl.store(insecure, std::memory_order_relaxed);
}

void Client::set_global_ca_bundle_path(std::string path) {
  std::lock_guard<std::mutex> lock(g_ca_mutex);
  g_ca_bundle_path = std::move(path);
}

bool Client::is_effective_insecure_ssl(bool strict_tls) {
  if (strict_tls) {
    return false;
  }
  return g_insecure_ssl.load(std::memory_order_relaxed);
}

bool Client::validate_ca_bundle_file(const std::string &path,
                                     std::string *error_out) {
  if (path.empty()) {
    if (error_out) *error_out = "Empty CA bundle path";
    return false;
  }
  std::error_code ec;
  const std::filesystem::path fs_path(path);
  if (!std::filesystem::exists(fs_path, ec) || ec) {
    if (error_out) *error_out = "CA bundle file does not exist";
    return false;
  }
  if (!std::filesystem::is_regular_file(fs_path, ec) || ec) {
    if (error_out) *error_out = "CA bundle path is not a regular file";
    return false;
  }
  const std::uintmax_t sz = std::filesystem::file_size(fs_path, ec);
  if (ec || sz == 0 || sz > kMaxCaBundleBytes) {
    if (error_out) *error_out = "CA bundle file is empty or exceeds 4 MiB limit";
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    if (error_out) *error_out = "Unable to open CA bundle file";
    return false;
  }
  std::string content(static_cast<std::size_t>(sz), '\0');
  in.read(content.data(), static_cast<std::streamsize>(sz));
  if (content.find("-----BEGIN CERTIFICATE-----") == std::string::npos) {
    if (error_out) *error_out = "CA bundle file does not contain a PEM certificate";
    return false;
  }
  return true;
}

bool Client::apply_tls_ca_to_curl(void *curl_handle,
                                  bool strict_tls,
                                  const std::string &explicit_ca_path) {
  (void)strict_tls;
  if (!curl_handle) {
    return false;
  }
  std::string ca_path = explicit_ca_path;
  if (ca_path.empty()) {
    std::lock_guard<std::mutex> lock(g_ca_mutex);
    ca_path = g_ca_bundle_path;
  }
  if (ca_path.empty()) {
#if defined(__linux__)
    // Portable Linux / Raspberry Pi binaries statically link libcurl+mbedTLS;
    // discover the distribution's trusted root CA bundle automatically when no
    // explicit --cacert is passed.
    static constexpr const char *kLinuxCaCandidates[] = {
        "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Raspberry Pi OS / Alpine
        "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora / RHEL / Rocky / Alma
        "/etc/ssl/ca-bundle.pem",             // openSUSE / SLES
        "/etc/ssl/cert.pem",                  // Arch / Void / musl
    };
    std::error_code ec;
    for (const char *cand : kLinuxCaCandidates) {
      if (std::filesystem::is_regular_file(cand, ec) && !ec) {
        ca_path = cand;
        break;
      }
      ec.clear();
    }
#endif
  }
  if (ca_path.empty()) {
    return false;
  }
  CURL *curl = static_cast<CURL *>(curl_handle);
  curl_easy_setopt(curl, CURLOPT_CAINFO, ca_path.c_str());
  return true;
}

} // namespace c64ermu::networking::http
