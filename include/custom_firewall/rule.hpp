#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace custom_firewall {

enum class Family {
    Inet,
    IPv4,
    IPv6,
    Bridge,
    Arp,
};

enum class Hook {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
};

enum class ChainType {
    Filter,
    Nat,
    Route,
};

enum class Policy {
    Accept,
    Drop,
};

enum class Verdict {
    Accept,
    Drop,
    Reject,
};

enum class L4Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
};

struct PortRange {
    uint16_t first = 0;
    uint16_t last = 0;
};

struct Cidr {
    std::string address;
    uint8_t prefix = 0;
};

struct IpMatch {
    std::optional<Cidr> source;
    std::optional<Cidr> destination;
};

struct TransportMatch {
    L4Protocol protocol = L4Protocol::Tcp;
    std::optional<PortRange> source_port;
    std::optional<PortRange> destination_port;
};

using Match = std::variant<IpMatch, TransportMatch>;

struct Rule {
    Family family = Family::Inet;
    std::string table;
    std::string chain;
    std::vector<Match> matches;
    Verdict verdict = Verdict::Accept;
    std::optional<uint64_t> handle;
    std::optional<std::string> comment;
};

struct Chain {
    Family family = Family::Inet;
    std::string table;
    std::string name;
    std::optional<ChainType> type;
    std::optional<Hook> hook;
    std::optional<int> priority;
    std::optional<Policy> policy;
};

struct Table {
    Family family = Family::Inet;
    std::string name;
};

struct Ruleset {
    std::vector<Table> tables;
    std::vector<Chain> chains;
    std::vector<Rule> rules;
};

struct RulesetSelector {
    std::optional<Family> family;
    std::optional<std::string> table;
    std::optional<std::string> chain;
};

[[nodiscard]] std::string to_string(Family family);
[[nodiscard]] std::string to_string(Hook hook);
[[nodiscard]] std::string to_string(ChainType type);
[[nodiscard]] std::string to_string(Policy policy);
[[nodiscard]] std::string to_string(Verdict verdict);
[[nodiscard]] std::string to_string(L4Protocol protocol);

} // namespace custom_firewall

