#include "custom_firewall/ruleset_builder.hpp"

#include "custom_firewall/error.hpp"

#include <charconv>

namespace custom_firewall {

namespace {

uint8_t parse_prefix(const std::string& value)
{
    unsigned int prefix = 0;
    const auto* begin = value.data();
    const auto* end = value.data() + value.size();
    const auto result = std::from_chars(begin, end, prefix);

    if (result.ec != std::errc {} || result.ptr != end || prefix > 128) {
        throw Error("invalid CIDR prefix: " + value);
    }

    return static_cast<uint8_t>(prefix);
}

PortRange one_port(uint16_t port)
{
    return PortRange {port, port};
}

} // namespace

RulesetBuilder& RulesetBuilder::table(Family family, std::string name)
{
    ruleset_.tables.push_back(Table {family, std::move(name)});
    return *this;
}

RulesetBuilder& RulesetBuilder::base_chain(
    Family family,
    std::string table_name,
    std::string name,
    ChainType type,
    Hook hook,
    int priority,
    Policy policy)
{
    ruleset_.chains.push_back(Chain {
        family,
        std::move(table_name),
        std::move(name),
        type,
        hook,
        priority,
        policy});
    return *this;
}

RulesetBuilder& RulesetBuilder::chain(Family family, std::string table_name, std::string name)
{
    Chain chain;
    chain.family = family;
    chain.table = std::move(table_name);
    chain.name = std::move(name);
    ruleset_.chains.push_back(std::move(chain));
    return *this;
}

RuleBuilder RulesetBuilder::rule(Family family, std::string table_name, std::string chain_name)
{
    return RuleBuilder {*this, family, std::move(table_name), std::move(chain_name)};
}

RulesetBuilder& RulesetBuilder::add_rule(Rule rule)
{
    ruleset_.rules.push_back(std::move(rule));
    return *this;
}

Ruleset RulesetBuilder::build() const
{
    return ruleset_;
}

Ruleset RulesetBuilder::take()
{
    return std::exchange(ruleset_, {});
}

RuleBuilder::RuleBuilder(RulesetBuilder& owner, Family family, std::string table_name, std::string chain_name)
    : owner_(&owner)
{
    rule_.family = family;
    rule_.table = std::move(table_name);
    rule_.chain = std::move(chain_name);
}

RuleBuilder& RuleBuilder::source(std::string cidr)
{
    ip_match().source = cidr_from_string(cidr);
    return *this;
}

RuleBuilder& RuleBuilder::destination(std::string cidr)
{
    ip_match().destination = cidr_from_string(cidr);
    return *this;
}

RuleBuilder& RuleBuilder::tcp()
{
    transport_match(L4Protocol::Tcp);
    return *this;
}

RuleBuilder& RuleBuilder::udp()
{
    transport_match(L4Protocol::Udp);
    return *this;
}

RuleBuilder& RuleBuilder::icmp()
{
    transport_match(L4Protocol::Icmp);
    return *this;
}

RuleBuilder& RuleBuilder::icmpv6()
{
    transport_match(L4Protocol::Icmpv6);
    return *this;
}

RuleBuilder& RuleBuilder::source_port(uint16_t port)
{
    transport_match().source_port = one_port(port);
    return *this;
}

RuleBuilder& RuleBuilder::source_ports(uint16_t first, uint16_t last)
{
    transport_match().source_port = PortRange {first, last};
    return *this;
}

RuleBuilder& RuleBuilder::destination_port(uint16_t port)
{
    transport_match().destination_port = one_port(port);
    return *this;
}

RuleBuilder& RuleBuilder::destination_ports(uint16_t first, uint16_t last)
{
    transport_match().destination_port = PortRange {first, last};
    return *this;
}

RuleBuilder& RuleBuilder::accept()
{
    rule_.verdict = Verdict::Accept;
    return *this;
}

RuleBuilder& RuleBuilder::drop()
{
    rule_.verdict = Verdict::Drop;
    return *this;
}

RuleBuilder& RuleBuilder::reject()
{
    rule_.verdict = Verdict::Reject;
    return *this;
}

RuleBuilder& RuleBuilder::comment(std::string value)
{
    rule_.comment = std::move(value);
    return *this;
}

RulesetBuilder& RuleBuilder::add()
{
    owner_->add_rule(build());
    return *owner_;
}

Rule RuleBuilder::build() const
{
    return rule_;
}

IpMatch& RuleBuilder::ip_match()
{
    for (auto& match : rule_.matches) {
        if (auto* ip = std::get_if<IpMatch>(&match)) {
            return *ip;
        }
    }

    rule_.matches.push_back(IpMatch {});
    return std::get<IpMatch>(rule_.matches.back());
}

TransportMatch& RuleBuilder::transport_match()
{
    for (auto& match : rule_.matches) {
        if (auto* transport = std::get_if<TransportMatch>(&match)) {
            return *transport;
        }
    }

    rule_.matches.push_back(TransportMatch {});
    return std::get<TransportMatch>(rule_.matches.back());
}

TransportMatch& RuleBuilder::transport_match(L4Protocol protocol)
{
    for (auto& match : rule_.matches) {
        if (auto* transport = std::get_if<TransportMatch>(&match)) {
            transport->protocol = protocol;
            return *transport;
        }
    }

    TransportMatch transport;
    transport.protocol = protocol;
    rule_.matches.push_back(transport);
    return std::get<TransportMatch>(rule_.matches.back());
}

Cidr cidr_from_string(const std::string& value)
{
    const auto slash = value.find('/');
    if (slash == std::string::npos) {
        throw Error("CIDR must include a prefix length: " + value);
    }

    Cidr cidr;
    cidr.address = value.substr(0, slash);
    cidr.prefix = parse_prefix(value.substr(slash + 1));

    if (cidr.address.empty()) {
        throw Error("CIDR address is empty: " + value);
    }

    return cidr;
}

} // namespace custom_firewall
