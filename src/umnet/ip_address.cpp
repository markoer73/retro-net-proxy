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

/*
 * IPv4/IPv6 text parsing and formatting (see the header). Strict
 * parsers: every malformed shape is rejected, never partially parsed.
 */

#include "umnet/ip_address.hpp"

#include <cctype>
#include <cstdio>
#include <cstring>
#include <vector>

namespace umnet {

namespace {

bool parse_ipv4_octet(const char *text, std::size_t length, uint8_t *out) {
  if (length == 0 || length > 3) {
    return false;
  }
  // SBP-073a: Reject leading-zero octets (e.g. "012", "0177") to prevent octal
  // IPv4 SSRF bypasses where callers disagree on decimal vs octal semantics.
  if (length > 1 && text[0] == '0') {
    return false;
  }
  uint32_t value = 0;
  for (std::size_t i = 0; i < length; ++i) {
    const char c = text[i];
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + static_cast<uint32_t>(c - '0');
  }
  if (value > 255) {
    return false;
  }
  *out = static_cast<uint8_t>(value);
  return true;
}

bool parse_hex_group(const char *text, std::size_t length, uint16_t *out) {
  if (length == 0 || length > 4) {
    return false;
  }
  uint32_t value = 0;
  for (std::size_t i = 0; i < length; ++i) {
    const char c = text[i];
    uint32_t digit;
    if (c >= '0' && c <= '9') {
      digit = static_cast<uint32_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      digit = static_cast<uint32_t>(c - 'a') + 10;
    } else if (c >= 'A' && c <= 'F') {
      digit = static_cast<uint32_t>(c - 'A') + 10;
    } else {
      return false;
    }
    value = value * 16 + digit;
  }
  *out = static_cast<uint16_t>(value);
  return true;
}

} // namespace

std::optional<Ipv4Address> Ipv4Address::parse(const std::string &text) {
  if (text.empty() || text.size() > 15) {
    return std::nullopt;
  }
  uint8_t octets[4] = {};
  std::size_t octet = 0;
  std::size_t run_start = 0;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    if (i == text.size() || text[i] == '.') {
      if (octet >= 4) {
        return std::nullopt;
      }
      if (!parse_ipv4_octet(text.c_str() + run_start, i - run_start,
                            &octets[octet])) {
        return std::nullopt;
      }
      ++octet;
      run_start = i + 1;
    }
  }
  if (octet != 4) {
    return std::nullopt;
  }
  const uint32_t address = (static_cast<uint32_t>(octets[0]) << 24) |
                           (static_cast<uint32_t>(octets[1]) << 16) |
                           (static_cast<uint32_t>(octets[2]) << 8) |
                           static_cast<uint32_t>(octets[3]);
  return Ipv4Address(address);
}

std::string Ipv4Address::to_string() const {
  char buffer[16];
  std::snprintf(buffer, sizeof(buffer), "%u.%u.%u.%u",
                static_cast<unsigned>(address_ >> 24),
                static_cast<unsigned>((address_ >> 16) & 0xFF),
                static_cast<unsigned>((address_ >> 8) & 0xFF),
                static_cast<unsigned>(address_ & 0xFF));
  return buffer;
}

std::optional<Ipv6Address> Ipv6Address::parse(const std::string &text) {
  if (text.empty() || text.size() > 45) {
    return std::nullopt;
  }
  const char *c = text.c_str();

  // Optional embedded IPv4 tail ("::ffff:1.2.3.4").
  uint16_t v4_groups[2] = {};
  bool has_v4_tail = false;
  const char *tail_start = nullptr;
  const char *last_colon = std::strrchr(c, ':');
  if (last_colon != nullptr && std::strchr(last_colon + 1, '.') != nullptr) {
    const auto parsed = Ipv4Address::parse(std::string(last_colon + 1));
    if (!parsed.has_value()) {
      return std::nullopt;
    }
    v4_groups[0] = static_cast<uint16_t>((parsed->value() >> 16) & 0xFFFF);
    v4_groups[1] = static_cast<uint16_t>(parsed->value() & 0xFFFF);
    has_v4_tail = true;
    tail_start = last_colon + 1;
  }

  uint16_t before[9] = {};
  std::size_t n_before = 0;
  uint16_t after[9] = {};
  std::size_t n_after = 0;
  bool seen_separator = false;
  bool in_after = false;
  const char *group_start = c;

  for (const char *p = c;; ++p) {
    const bool at_end = (*p == '\0') || (p == tail_start);
    if (at_end) {
      if (p != group_start) {
        uint16_t group = 0;
        if (!parse_hex_group(group_start,
                             static_cast<std::size_t>(p - group_start),
                             &group)) {
          return std::nullopt;
        }
        if (in_after) {
          if (n_after >= 8) {
            return std::nullopt;
          }
          after[n_after++] = group;
        } else {
          if (n_before >= 8) {
            return std::nullopt;
          }
          before[n_before++] = group;
        }
      }
      break;
    }
    if (*p != ':') {
      continue;
    }
    // A single ':' terminates the pending group.
    if (p != group_start) {
      uint16_t group = 0;
      if (!parse_hex_group(group_start,
                           static_cast<std::size_t>(p - group_start),
                           &group)) {
        return std::nullopt;
      }
      if (in_after) {
        if (n_after >= 8) {
          return std::nullopt;
        }
        after[n_after++] = group;
      } else {
        if (n_before >= 8) {
          return std::nullopt;
        }
        before[n_before++] = group;
      }
      group_start = p + 1;
    }
    if (p[1] == ':') {
      // The second colon of a "::" zero run.
      if (seen_separator) {
        return std::nullopt; // two runs
      }
      seen_separator = true;
      in_after = true;
      group_start = p + 2;
      ++p; // consume the second colon
    } else if (p == c) {
      return std::nullopt; // leading single ':'
    } else if (p[1] == '\0') {
      return std::nullopt; // trailing single ':'
    }
  }

  // The v4 tail contributes the final two groups.
  if (has_v4_tail) {
    uint16_t *target = in_after ? after : before;
    std::size_t &count = in_after ? n_after : n_before;
    if (count > 6) {
      return std::nullopt;
    }
    target[count++] = v4_groups[0];
    target[count++] = v4_groups[1];
  }

  const std::size_t total = n_before + n_after;
  if (seen_separator) {
    if (total >= 8) {
      return std::nullopt; // "::" must replace at least one group
    }
  } else if (total != 8) {
    return std::nullopt; // full form requires exactly eight groups
  }

  Ipv6Address address;
  std::size_t out = 0;
  for (std::size_t i = 0; i < n_before; ++i) {
    address.bytes_[out++] = static_cast<uint8_t>(before[i] >> 8);
    address.bytes_[out++] = static_cast<uint8_t>(before[i] & 0xFF);
  }
  const std::size_t zeros = 8 - total;
  for (std::size_t i = 0; i < zeros; ++i) {
    address.bytes_[out++] = 0;
    address.bytes_[out++] = 0;
  }
  for (std::size_t i = 0; i < n_after; ++i) {
    address.bytes_[out++] = static_cast<uint8_t>(after[i] >> 8);
    address.bytes_[out++] = static_cast<uint8_t>(after[i] & 0xFF);
  }
  return address;
}

std::string Ipv6Address::to_string() const {
  // Find the longest run of zero groups (length >= 2) to compress.
  uint16_t groups[8] = {};
  for (std::size_t i = 0; i < 8; ++i) {
    groups[i] = static_cast<uint16_t>((bytes_[i * 2] << 8) | bytes_[i * 2 + 1]);
  }
  std::size_t best_start = 8;
  std::size_t best_length = 0;
  std::size_t run_start = 8;
  std::size_t run_length = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    if (groups[i] == 0) {
      if (run_length == 0) {
        run_start = i;
      }
      ++run_length;
      if (run_length > best_length) {
        best_length = run_length;
        best_start = run_start;
      }
    } else {
      run_length = 0;
    }
  }
  if (best_length < 2) {
    best_start = 8;
    best_length = 0;
  }

  std::string out;
  char buffer[8];
  for (std::size_t i = 0; i < 8; ++i) {
    if (i == best_start) {
      // The compressed zero run: "::" at the start, otherwise a
      // separator plus the run marker (two colons in total). The run
      // is self-closing — the next group skips its own separator.
      if (i == 0) {
        out += "::";
      } else {
        if (out.back() != ':') {
          out += ':';
        }
        out += ':';
      }
      i += best_length - 1;
      continue;
    }
    if (i != 0 && out.back() != ':') {
      out += ':';
    }
    std::snprintf(buffer, sizeof(buffer), "%x", static_cast<unsigned>(groups[i]));
    out += buffer;
  }
  if (out.empty()) {
    out = "::";
  }
  return out;
}

bool is_restricted_or_ambiguous_host(std::string_view raw_host,
                                     std::string *out_normalized_host) {
  std::string host(raw_host);
  while (!host.empty() && host.back() == '.') {
    host.pop_back();
  }
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
    while (!host.empty() && host.back() == '.') {
      host.pop_back();
    }
  }
  if (out_normalized_host) {
    *out_normalized_host = host;
  }
  if (host.empty()) {
    return true;
  }

  for (unsigned char c : host) {
    if (c == '\0' || c < 0x20u || c == 0x7Fu || std::isspace(c) || c == '@' ||
        c == '/' || c == '\\' || c == '?' || c == '#' || c == '[' ||
        c == ']' || c == '%') {
      return true;
    }
  }

  std::string lower = host;
  for (char &ch : lower) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }

  auto has_suffix = [&](std::string_view suffix) {
    return lower.size() > suffix.size() &&
           lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) ==
               0;
  };
  if (lower == "localhost" || has_suffix(".localhost") ||
      has_suffix(".local") || has_suffix(".internal") ||
      has_suffix(".arpa")) {
    return true;
  }

  if (host.find(':') != std::string::npos) {
    return !Ipv6Address::parse(host).has_value();
  }

  std::vector<std::string_view> labels;
  std::size_t start = 0;
  while (start <= lower.size()) {
    const std::size_t dot = lower.find('.', start);
    const std::string_view seg =
        (dot == std::string_view::npos)
            ? std::string_view(lower).substr(start)
            : std::string_view(lower).substr(start, dot - start);
    if (seg.empty()) {
      return true;
    }
    labels.push_back(seg);
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }

  auto is_decimal_token = [](std::string_view tok) {
    if (tok.empty()) return false;
    for (unsigned char c : tok) {
      if (c < '0' || c > '9') return false;
    }
    return true;
  };
  auto is_hex_token = [](std::string_view tok) {
    if (tok.size() <= 2 || tok[0] != '0' || tok[1] != 'x') return false;
    for (std::size_t i = 2; i < tok.size(); ++i) {
      const unsigned char c = static_cast<unsigned char>(tok[i]);
      if (!std::isxdigit(c)) return false;
    }
    return true;
  };

  bool all_c_numeric = !labels.empty();
  for (std::string_view lbl : labels) {
    if (!is_decimal_token(lbl) && !is_hex_token(lbl)) {
      all_c_numeric = false;
      break;
    }
  }
  if (all_c_numeric) {
    // Reject single-integer, 2/3-part shorthand, 0x-hex, or leading-zero octal
    // IPv4 forms. Only strict 4-octet canonical decimal quads proceed to policy.
    if (labels.size() != 4) {
      return true;
    }
    for (std::string_view lbl : labels) {
      if (!is_decimal_token(lbl)) {
        return true;
      }
      if (lbl.size() > 1 && lbl[0] == '0') {
        return true;
      }
    }
    return !Ipv4Address::parse(host).has_value();
  }

  return false;
}

} // namespace umnet
