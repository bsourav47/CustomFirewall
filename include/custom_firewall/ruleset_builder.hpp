#pragma once

#include "custom_firewall/rule.hpp"

#include <string>
#include <utility>

namespace custom_firewall {

class RuleBuilder;

class RulesetBuilder {
public:
    RulesetBuilder& table(Family family, std::string name);
    RulesetBuilder& base_chain(
        Family family,
        std::string table,
        std::string name,
        ChainType type,
        Hook hook,
        int priority,
        Policy policy);
    RulesetBuilder& chain(Family family, std::string table, std::string name);

    RuleBuilder rule(Family family, std::string table, std::string chain);
    RulesetBuilder& add_rule(Rule rule);

    [[nodiscard]] Ruleset build() const;
    [[nodiscard]] Ruleset take();

private:
    Ruleset ruleset_;
};

class RuleBuilder {
public:
    RuleBuilder(RulesetBuilder& owner, Family family, std::string table, std::string chain);

    RuleBuilder& source(std::string cidr);
    RuleBuilder& destination(std::string cidr);
    RuleBuilder& tcp();
    RuleBuilder& udp();
    RuleBuilder& icmp();
    RuleBuilder& icmpv6();
    RuleBuilder& source_port(uint16_t port);
    RuleBuilder& source_ports(uint16_t first, uint16_t last);
    RuleBuilder& destination_port(uint16_t port);
    RuleBuilder& destination_ports(uint16_t first, uint16_t last);
    RuleBuilder& accept();
    RuleBuilder& drop();
    RuleBuilder& reject();
    RuleBuilder& comment(std::string value);

    RulesetBuilder& add();
    [[nodiscard]] Rule build() const;

private:
    IpMatch& ip_match();
    TransportMatch& transport_match();
    TransportMatch& transport_match(L4Protocol protocol);

    RulesetBuilder* owner_;
    Rule rule_;
};

[[nodiscard]] Cidr cidr_from_string(const std::string& value);

} // namespace custom_firewall
