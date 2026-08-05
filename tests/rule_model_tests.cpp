#include "custom_firewall/rule.hpp"
#include "custom_firewall/ruleset_builder.hpp"

#include <cassert>
#include <variant>

int main()
{
    using namespace custom_firewall;

    assert(to_string(Family::Inet) == "inet");
    assert(to_string(Family::IPv4) == "ip");
    assert(to_string(Hook::Input) == "input");
    assert(to_string(ChainType::Filter) == "filter");
    assert(to_string(Policy::Drop) == "drop");
    assert(to_string(Verdict::Accept) == "accept");
    assert(to_string(L4Protocol::Udp) == "udp");

    auto ruleset = RulesetBuilder {}
        .table(Family::Inet, "cfw")
        .base_chain(Family::Inet, "cfw", "input", ChainType::Filter, Hook::Input, 0, Policy::Drop)
        .rule(Family::Inet, "cfw", "input")
            .source("10.0.0.0/8")
            .tcp()
            .destination_port(443)
            .accept()
            .comment("allow internal https")
            .add()
        .build();

    assert(ruleset.tables.size() == 1);
    assert(ruleset.chains.size() == 1);
    assert(ruleset.rules.size() == 1);
    assert(ruleset.rules[0].matches.size() == 2);
    assert(ruleset.rules[0].verdict == Verdict::Accept);
    assert(ruleset.rules[0].comment == "allow internal https");

    const auto& ip = std::get<IpMatch>(ruleset.rules[0].matches[0]);
    assert(ip.source->address == "10.0.0.0");
    assert(ip.source->prefix == 8);

    const auto& transport = std::get<TransportMatch>(ruleset.rules[0].matches[1]);
    assert(transport.protocol == L4Protocol::Tcp);
    assert(transport.destination_port->first == 443);
    assert(transport.destination_port->last == 443);

    auto dns_rule = RulesetBuilder {}
        .rule(Family::Inet, "cfw", "input")
            .udp()
            .destination_port(53)
            .accept()
            .add()
        .build()
        .rules[0];
    const auto& dns_transport = std::get<TransportMatch>(dns_rule.matches[0]);
    assert(dns_transport.protocol == L4Protocol::Udp);
    assert(dns_transport.destination_port->first == 53);

    auto ping_rule = RulesetBuilder {}
        .rule(Family::IPv4, "cfw", "input")
            .icmp()
            .accept()
            .add()
        .build()
        .rules[0];
    const auto& ping_transport = std::get<TransportMatch>(ping_rule.matches[0]);
    assert(ping_transport.protocol == L4Protocol::Icmp);

    return 0;
}
