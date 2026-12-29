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
 * IPv4 and IPv6 address arithmetic for the umnet destination policy.
 *
 * Parsing is strict (no partial parses, no trailing junk) and CIDR
 * containment handles prefixes that straddle byte boundaries, which is
 * the arithmetic the user-configurable address rules need.
 */

#ifndef C64ERMU_UMNET_IP_ADDRESS_HPP
#define C64ERMU_UMNET_IP_ADDRESS_HPP

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace umnet {

/**
 * @brief Return true when a candidate hostname/IP literal is a restricted local/internal
 *        domain (after normalizing trailing dots) or an ambiguous shorthand/octal/hex/decimal
 *        IPv4 representation that bypasses canonical dotted-quad checks.
 *
 * Canonical dotted-quad IPv4 literals (four decimal octets without leading zeros) and
 * strict IPv6 literals return false here so callers can pass the normalized host to
 * Ipv4Address::parse / Ipv6Address::parse and DestinationPolicy::address_allows.
 *
 * @param raw_host Candidate host or bracketed IPv6 literal (without port).
 * @param out_normalized_host Optional normalized host (unbracketed, trailing dots removed).
 * @return true if the host must be blocked outright as a restricted or ambiguous target.
 */
bool is_restricted_or_ambiguous_host(
    std::string_view raw_host, std::string *out_normalized_host = nullptr);

/** IPv4 address in network byte order. */
class Ipv4Address {
public:
  Ipv4Address() = default;
  explicit constexpr Ipv4Address(uint32_t address) : address_(address) {}

  /** @brief The address as a network-order word. */
  constexpr uint32_t value() const { return address_; }

  /**
   * @brief Parse a strict dotted-quad text form.
   *
   * @param text Candidate string (four octets, 0-255, nothing else).
   *
   * @return The address, or nullopt on any malformed shape.
   */
  static std::optional<Ipv4Address> parse(const std::string &text);

  /** @brief Canonical dotted-quad form. */
  std::string to_string() const;

  /**
   * @brief Test membership in a CIDR subnet.
   *
   * @param prefix Subnet base address (host bits ignored).
   * @param prefix_length Prefix length 0..32.
   *
   * @return true when the address lies inside the subnet.
   */
  constexpr bool in_subnet(Ipv4Address prefix, uint8_t prefix_length) const {
    if (prefix_length > 32) {
      return false;
    }
    if (prefix_length == 0) {
      return true;
    }
    const uint32_t mask =
        (prefix_length == 32) ? 0xFFFFFFFFu : (~0u << (32 - prefix_length));
    return (address_ & mask) == (prefix.value() & mask);
  }

  constexpr bool operator==(const Ipv4Address &other) const {
    return address_ == other.address_;
  }

private:
  uint32_t address_ = 0;
};

/** IPv6 address as sixteen bytes in network order. */
class Ipv6Address {
public:
  Ipv6Address() = default;

  /**
   * @brief Parse strict IPv6 text forms.
   *
   * Accepts full 8-group form, one "::" zero run, and the IPv4-mapped
   * tail ("::ffff:1.2.3.4"). Rejects anything else.
   *
   * @param text Candidate string.
   *
   * @return The address, or nullopt on any malformed shape.
   */
  static std::optional<Ipv6Address> parse(const std::string &text);

  /** @brief Canonical compressed form (RFC 5952 style, longest run). */
  std::string to_string() const;

  /**
   * @brief Test membership in a CIDR subnet.
   *
   * Handles prefixes that straddle byte boundaries by masking the
   * partial byte with the correct leading-bit mask.
   *
   * @param prefix Subnet base address.
   * @param prefix_length Prefix length 0..128.
   *
   * @return true when the address lies inside the subnet.
   */
  bool in_subnet(const Ipv6Address &prefix, uint8_t prefix_length) const {
    if (prefix_length > 128) {
      return false;
    }
    const std::size_t full_bytes = prefix_length / 8;
    for (std::size_t i = 0; i < full_bytes; ++i) {
      if (bytes_[i] != prefix.bytes_[i]) {
        return false;
      }
    }
    const uint8_t remainder = prefix_length % 8;
    if (remainder == 0) {
      return true;
    }
    const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remainder));
    return (bytes_[full_bytes] & mask) == (prefix.bytes_[full_bytes] & mask);
  }

  /** @brief Byte access in network order. */
  uint8_t operator[](std::size_t index) const { return bytes_[index]; }

  /** @brief Build an address from sixteen network-order bytes. */
  static Ipv6Address from_bytes(const uint8_t *bytes) {
    Ipv6Address address;
    for (std::size_t i = 0; i < 16; ++i) {
      address.bytes_[i] = bytes[i];
    }
    return address;
  }

  bool operator==(const Ipv6Address &other) const {
    return bytes_ == other.bytes_;
  }

private:
  std::array<uint8_t, 16> bytes_{};
};

} // namespace umnet

#endif // C64ERMU_UMNET_IP_ADDRESS_HPP
