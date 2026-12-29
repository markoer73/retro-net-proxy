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
 * Guest-to-host reachability policy for the umnet relay seams.
 *
 * The emulated guest runs attacker-controlled software; the host is the
 * asset. Everything the stack relays toward real host sockets must pass
 * this policy: the destination address must survive the address rules
 * (hard-refused ranges first, user rules next, built-in RFC 6890
 * baseline last — first match wins, default deny) and the destination
 * port must be on an allowlist.
 *
 * Users configure additional rules as CIDR strings ("allow
 * 192.168.1.0/24", "deny 8.8.4.0/24", IPv4 and IPv6 both) via CLI/CFG;
 * rules are validated at parse time. Allow rules that lie fully inside
 * a hard-refused range (loopback, link-local/cloud metadata, the
 * virtual network itself, the IPv4-mapped bypass) are rejected — a
 * poisoned configuration cannot silently widen host reachability.
 */

#ifndef C64ERMU_UMNET_DESTINATION_POLICY_HPP
#define C64ERMU_UMNET_DESTINATION_POLICY_HPP

#include "umnet/ip_address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace umnet {

class DestinationPolicy {
public:
  /** Maximum number of user address rules (DoS bound on evaluation). */
  static constexpr std::size_t kMaxRules = 32;
  /** Maximum number of ports per protocol on the allowlist. */
  static constexpr std::size_t kMaxPorts = 32;

  /**
   * @brief Construct the default policy: conservative ports and the
   * RFC 6890 address baseline as built-in rules.
   */
  DestinationPolicy() {
    // IPv4: refuse every special-purpose range, allow global unicast.
    for (const auto &range : kRefusedIpv4Ranges) {
      builtins_.push_back(Rule{false, Ipv4Address(range.base), Ipv6Address(),
                               range.length, false});
    }
    builtins_.push_back(Rule{false, Ipv4Address(0), Ipv6Address(), 0, true});
    // IPv6: refuse specials, allow global unicast (2000::/3).
    for (const Rule &rule : refused_ipv6_rules()) {
      builtins_.push_back(rule);
    }
    builtins_.push_back(Rule{true, Ipv4Address(), Ipv6Address::parse("2000::").value_or(Ipv6Address()), 3, true});
    builtins_.push_back(Rule{true, Ipv4Address(), Ipv6Address(), 0, false});
  }

  /**
   * @brief Build the default policy with the default port allowlists.
   *
   * UDP: NTP (123) only; DNS (53) is answered internally by the stack
   * and is never relayed. TCP: classic Internet client ports only.
   *
   * @return The default policy instance.
   */
  static DestinationPolicy default_policy() {
    DestinationPolicy policy;
    policy.allow_udp_port(123);
    const uint16_t tcp_ports[] = {21, 23, 70, 80, 110, 143,
                                  443, 993, 995, 6667, 6697};
    for (uint16_t port : tcp_ports) {
      policy.allow_tcp_port(port);
    }
    return policy;
  }

  /**
   * @brief Record the stack's own virtual network as hard-refused.
   *
   * The guest cannot relay to its own virtual subnet.
   *
   * @param base Subnet base address.
   * @param prefix_length Prefix length.
   */
  void set_virtual_net(Ipv4Address base, uint8_t prefix_length) {
    virtual_net_ = base;
    virtual_net_length_ = prefix_length;
  }

  /**
   * @brief Add a user address rule from a CIDR string.
   *
   * Format: "allow <a.b.c.d/len>" or "deny <x::y/len>" (IPv4 and IPv6
   * both supported). Allow rules fully inside a hard-refused range are
   * rejected, as are malformed strings and rules beyond the cap.
   *
   * @param rule The rule string.
   *
   * @return true when the rule was accepted.
   */

  /** @brief Number of accepted user address rules. */
  std::size_t user_rule_count() const { return user_rules_.size(); }

  bool add_rule(const std::string &rule) {
    // Format: "allow <cidr>" or "deny <cidr>", single space.
    const std::size_t space = rule.find(' ');
    if (space == std::string::npos || space == 0 || space + 1 >= rule.size()) {
      return false;
    }
    const std::string action = rule.substr(0, space);
    const std::string cidr = rule.substr(space + 1);
    if (cidr.find(' ') != std::string::npos) {
      return false;
    }
    bool allow = false;
    if (action == "allow") {
      allow = true;
    } else if (action != "deny") {
      return false;
    }
    const std::size_t slash = cidr.find('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 >= cidr.size()) {
      return false;
    }
    const std::string address_text = cidr.substr(0, slash);
    const std::string length_text = cidr.substr(slash + 1);
    if (length_text.empty() || length_text.size() > 3) {
      return false;
    }
    uint32_t length = 0;
    for (char c : length_text) {
      if (c < '0' || c > '9') {
        return false;
      }
      length = length * 10 + static_cast<uint32_t>(c - '0');
    }
    if (user_rules_.size() >= kMaxRules) {
      return false;
    }
    if (const auto v4 = Ipv4Address::parse(address_text)) {
      if (length > 32) {
        return false;
      }
      if (allow &&
          allow_rule_is_hard_refused(false, *v4, Ipv6Address{},
                                     static_cast<uint8_t>(length))) {
        return false;
      }
      user_rules_.push_back(
          Rule{false, *v4, Ipv6Address(), static_cast<uint8_t>(length), allow});
      return true;
    }
    if (const auto v6 = Ipv6Address::parse(address_text)) {
      if (length > 128) {
        return false;
      }
      if (allow &&
          allow_rule_is_hard_refused(true, Ipv4Address(), *v6,
                                     static_cast<uint8_t>(length))) {
        return false;
      }
      user_rules_.push_back(
          Rule{true, Ipv4Address(), *v6, static_cast<uint8_t>(length), allow});
      return true;
    }
    return false;
  }

  /** @brief Permit relaying to a TCP destination port. */
  void allow_tcp_port(uint16_t port) { add_port(tcp_ports_, port); }

  /** @brief Permit relaying to a UDP destination port. */
  void allow_udp_port(uint16_t port) { add_port(udp_ports_, port); }

  /** @brief Report whether a TCP destination port may be reached. */
  bool tcp_allowed(uint16_t port) const {
    return has_port(tcp_ports_, port);
  }

  /** @brief Report whether a UDP destination port may be reached. */
  bool udp_allowed(uint16_t port) const {
    return has_port(udp_ports_, port);
  }

  /**
   * @brief Evaluate an IPv4 destination against the address rules.
   *
   * Order: hard-refused ranges, user rules, built-in baseline; the
   * first match decides, no match denies.
   *
   * @param address Candidate destination.
   *
   * @return true when relaying to the address is permitted.
   */
  bool address_allows(Ipv4Address address) const {
    if (in_hard_refused(address)) {
      return false;
    }
    for (const Rule &rule : user_rules_) {
      if (!rule.is_ipv6 &&
          address.in_subnet(rule.prefix_v4, rule.prefix_length)) {
        return rule.allow;
      }
    }
    for (const Rule &rule : builtins_) {
      if (!rule.is_ipv6 &&
          address.in_subnet(rule.prefix_v4, rule.prefix_length)) {
        return rule.allow;
      }
    }
    return false;
  }

  /**
   * @brief Evaluate an IPv6 destination against the address rules.
   *
   * @param address Candidate destination.
   *
   * @return true when relaying to the address is permitted.
   */
  bool address_allows(const Ipv6Address &address) const {
    if (in_hard_refused(address)) {
      return false;
    }
    for (const Rule &rule : user_rules_) {
      if (rule.is_ipv6 &&
          address.in_subnet(rule.prefix_v6, rule.prefix_length)) {
        return rule.allow;
      }
    }
    for (const Rule &rule : builtins_) {
      if (rule.is_ipv6 &&
          address.in_subnet(rule.prefix_v6, rule.prefix_length)) {
        return rule.allow;
      }
    }
    return false;
  }

  /**
   * @brief Classify an IPv4 address as globally routable (baseline).
   *
   * @param ip Destination address in network byte order.
   *
   * @return true only for global unicast addresses.
   */
  static bool is_global_unicast(uint32_t ip) {
    const Ipv4Address address(ip);
    for (const auto &range : kRefusedIpv4Ranges) {
      if (address.in_subnet(Ipv4Address(range.base), range.length)) {
        return false;
      }
    }
    return true;
  }

private:
  struct Rule {
    bool is_ipv6 = false;
    Ipv4Address prefix_v4;
    Ipv6Address prefix_v6;
    uint8_t prefix_length = 0;
    bool allow = false;
  };

  /** IPv4 special-purpose ranges refused by the baseline (RFC 6890). */
  struct Ipv4Range {
    uint32_t base;
    uint8_t length;
  };
  static constexpr Ipv4Range kRefusedIpv4Ranges[] = {
      {0x00000000u, 8},   {0x0A000000u, 8},   {0x64400000u, 10},
      {0x7F000000u, 8},   {0xA9FE0000u, 16},  {0xAC100000u, 12},
      {0xC0000000u, 24},  {0xC0000200u, 24},  {0xC0586300u, 24},
      {0xC0A80000u, 16},  {0xC6120000u, 15},  {0xC6336400u, 24},
      {0xCB007100u, 24},  {0xE0000000u, 4},   {0xF0000000u, 4},
      {0xFFFFFFFFu, 32},
  };

  /** IPv6 ranges refused by the baseline. */
  static std::vector<Rule> refused_ipv6_rules() {
    std::vector<Rule> rules;
    const auto add = [&rules](const char *text, uint8_t length) {
      const auto prefix = Ipv6Address::parse(text);
      if (prefix.has_value()) {
        rules.push_back(Rule{true, Ipv4Address(), *prefix, length, false});
      }
    };
    add("::", 128);        // unspecified
    add("::1", 128);       // loopback
    add("fe80::", 10);     // link-local
    add("fc00::", 7);      // unique-local
    add("ff00::", 8);      // multicast
    add("64:ff9b::", 96);  // well-known NAT64 prefix
    add("::ffff:0:0", 96); // IPv4-mapped (evaluate natively per family)
    return rules;
  }

  bool in_hard_refused(Ipv4Address address) const {
    if (address.in_subnet(Ipv4Address(0x00000000u), 8) ||
        address.in_subnet(Ipv4Address(0x7F000000u), 8) ||
        address.in_subnet(Ipv4Address(0xA9FE0000u), 16) ||
        address.in_subnet(virtual_net_, virtual_net_length_)) {
      return true;
    }
    return false;
  }

  bool in_hard_refused(const Ipv6Address &address) const {
    const auto unspecified = Ipv6Address::parse("::");
    const auto loopback = Ipv6Address::parse("::1");
    const auto link_local = Ipv6Address::parse("fe80::");
    const auto nat64 = Ipv6Address::parse("64:ff9b::");
    const auto mapped = Ipv6Address::parse("::ffff:0:0");
    if (unspecified.has_value() && address.in_subnet(*unspecified, 128)) {
      return true;
    }
    if (loopback.has_value() && address.in_subnet(*loopback, 128)) {
      return true;
    }
    if (link_local.has_value() && address.in_subnet(*link_local, 10)) {
      return true;
    }
    if (nat64.has_value() && address.in_subnet(*nat64, 96)) {
      return true;
    }
    if (mapped.has_value() && address.in_subnet(*mapped, 96)) {
      return true;
    }
    return false;
  }

  /** A rule lies fully inside a hard-refused range (parse rejection). */
  bool allow_rule_is_hard_refused(bool is_ipv6, const Ipv4Address &prefix_v4,
                                  const Ipv6Address &prefix_v6,
                                  uint8_t prefix_length) const {
    if (!is_ipv6) {
      if ((prefix_length >= 8 && prefix_v4.in_subnet(Ipv4Address(0x00000000u), 8)) ||
          (prefix_length >= 8 && prefix_v4.in_subnet(Ipv4Address(0x7F000000u), 8)) ||
          (prefix_length >= 16 && prefix_v4.in_subnet(Ipv4Address(0xA9FE0000u), 16)) ||
          (prefix_length >= virtual_net_length_ &&
           prefix_v4.in_subnet(virtual_net_, virtual_net_length_))) {
        return true;
      }
      return false;
    }
    const auto unspecified = Ipv6Address::parse("::");
    const auto loopback = Ipv6Address::parse("::1");
    const auto link_local = Ipv6Address::parse("fe80::");
    const auto nat64 = Ipv6Address::parse("64:ff9b::");
    const auto mapped = Ipv6Address::parse("::ffff:0:0");
    if (prefix_length == 128 && unspecified.has_value() &&
        prefix_v6.in_subnet(*unspecified, 128)) {
      return true;
    }
    if (prefix_length == 128 && loopback.has_value() &&
        prefix_v6.in_subnet(*loopback, 128)) {
      return true;
    }
    if (prefix_length >= 10 && link_local.has_value() &&
        prefix_v6.in_subnet(*link_local, 10)) {
      return true;
    }
    if (prefix_length >= 96 && nat64.has_value() &&
        prefix_v6.in_subnet(*nat64, 96)) {
      return true;
    }
    if (prefix_length >= 96 && mapped.has_value() &&
        prefix_v6.in_subnet(*mapped, 96)) {
      return true;
    }
    return false;
  }

  static void add_port(std::array<uint16_t, kMaxPorts> &ports, uint16_t port) {
    for (std::size_t i = 0; i < kMaxPorts; ++i) {
      if (ports[i] == port) {
        return;
      }
      if (ports[i] == 0) {
        ports[i] = port;
        return;
      }
    }
    // Full: the policy is a fixed, reviewable surface; ignore extras.
  }

  static bool has_port(const std::array<uint16_t, kMaxPorts> &ports,
                       uint16_t port) {
    for (std::size_t i = 0; i < kMaxPorts && ports[i] != 0; ++i) {
      if (ports[i] == port) {
        return true;
      }
    }
    return false;
  }

  std::vector<Rule> user_rules_;
  std::vector<Rule> builtins_;
  Ipv4Address virtual_net_{0x0A000200u};
  uint8_t virtual_net_length_ = 24;
  std::array<uint16_t, kMaxPorts> tcp_ports_{};
  std::array<uint16_t, kMaxPorts> udp_ports_{};
};

} // namespace umnet

#endif // C64ERMU_UMNET_DESTINATION_POLICY_HPP
