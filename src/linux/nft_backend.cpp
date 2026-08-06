#include "backend.hpp"

#include "custom_firewall/error.hpp"
#include "nft_netlink.hpp"

#include <atomic>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <thread>
#include <type_traits>

#include <arpa/inet.h>
#include <libmnl/libmnl.h>
#include <libnftnl/chain.h>
#include <libnftnl/expr.h>
#include <libnftnl/rule.h>
#include <libnftnl/table.h>
#include <libnftnl/udata.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>

namespace custom_firewall {

namespace {

using linux_backend::NetlinkSocket;

uint8_t nft_family(Family family)
{
    switch (family) {
    case Family::Inet:
        return NFPROTO_INET;
    case Family::IPv4:
        return NFPROTO_IPV4;
    case Family::IPv6:
        return NFPROTO_IPV6;
    case Family::Bridge:
        return NFPROTO_BRIDGE;
    case Family::Arp:
        return NFPROTO_ARP;
    }
    return NFPROTO_INET;
}

int nft_hook(Hook hook)
{
    switch (hook) {
    case Hook::Prerouting:
        return NF_INET_PRE_ROUTING;
    case Hook::Input:
        return NF_INET_LOCAL_IN;
    case Hook::Forward:
        return NF_INET_FORWARD;
    case Hook::Output:
        return NF_INET_LOCAL_OUT;
    case Hook::Postrouting:
        return NF_INET_POST_ROUTING;
    }
    return NF_INET_LOCAL_IN;
}

uint32_t nft_policy(Policy policy)
{
    switch (policy) {
    case Policy::Accept:
        return NF_ACCEPT;
    case Policy::Drop:
        return NF_DROP;
    }
    return NF_ACCEPT;
}

uint32_t nft_verdict(Verdict verdict)
{
    switch (verdict) {
    case Verdict::Accept:
        return NF_ACCEPT;
    case Verdict::Drop:
        return NF_DROP;
    case Verdict::Reject:
        throw UnsupportedError("reject verdict requires expression-specific encoding");
    }
    return NF_ACCEPT;
}

int cmp_op_equal()
{
    return NFT_CMP_EQ;
}

int cmp_op_greater_equal()
{
    return NFT_CMP_GTE;
}

int cmp_op_less_equal()
{
    return NFT_CMP_LTE;
}

struct NftRuleDeleter {
    void operator()(struct nftnl_rule* rule) const
    {
        if (rule != nullptr) {
            nftnl_rule_free(rule);
        }
    }
};

struct NftUdataDeleter {
    void operator()(struct nftnl_udata_buf* udata) const
    {
        if (udata != nullptr) {
            nftnl_udata_buf_free(udata);
        }
    }
};

using NftRulePtr = std::unique_ptr<struct nftnl_rule, NftRuleDeleter>;
using NftUdataPtr = std::unique_ptr<struct nftnl_udata_buf, NftUdataDeleter>;

struct ParsedCidr {
    int address_family = AF_UNSPEC;
    std::array<uint8_t, 16> bytes {};
    uint8_t prefix = 0;
};

using BatchPayloadBuilder = std::function<void(struct nlmsghdr*)>;
using BatchHeaderBuilder = std::function<struct nlmsghdr*(char*, uint32_t)>;

void send_one(
    const std::string& operation,
    const BatchHeaderBuilder& build_header,
    const BatchPayloadBuilder& build_payload)
{
    char buffer[MNL_SOCKET_BUFFER_SIZE];
    auto* batch = mnl_nlmsg_batch_start(buffer, sizeof(buffer));
    auto sequence = linux_backend::next_sequence();

    nftnl_batch_begin(static_cast<char*>(mnl_nlmsg_batch_current(batch)), sequence++);
    mnl_nlmsg_batch_next(batch);

    const auto operation_sequence = sequence++;
    auto* nlh = build_header(static_cast<char*>(mnl_nlmsg_batch_current(batch)), operation_sequence);
    build_payload(nlh);
    mnl_nlmsg_batch_next(batch);

    nftnl_batch_end(static_cast<char*>(mnl_nlmsg_batch_current(batch)), sequence++);
    mnl_nlmsg_batch_next(batch);

    NetlinkSocket socket;
    socket.bind();
    socket.send(mnl_nlmsg_batch_head(batch), mnl_nlmsg_batch_size(batch));
    mnl_nlmsg_batch_stop(batch);

    try {
        linux_backend::check_ack(socket, operation_sequence);
    } catch (const SystemError& error) {
        throw SystemError(operation, error.code());
    }
}

struct nftnl_expr* allocate_expr(const char* name)
{
    auto* expr = nftnl_expr_alloc(name);
    if (expr == nullptr) {
        throw Error(std::string("nftnl_expr_alloc failed for ") + name);
    }
    return expr;
}

void add_payload_expr(
    struct nftnl_rule* raw,
    uint32_t dreg,
    uint32_t base,
    uint32_t offset,
    uint32_t length)
{
    auto* expr = allocate_expr("payload");
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_BASE, base);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_DREG, dreg);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_OFFSET, offset);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_LEN, length);
    nftnl_rule_add_expr(raw, expr);
}

void add_meta_expr(struct nftnl_rule* raw, uint32_t dreg, uint32_t key)
{
    auto* expr = allocate_expr("meta");
    nftnl_expr_set_u32(expr, NFTNL_EXPR_META_KEY, key);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_META_DREG, dreg);
    nftnl_rule_add_expr(raw, expr);
}

void add_cmp_expr(
    struct nftnl_rule* raw,
    uint32_t sreg,
    uint32_t op,
    const void* data,
    uint32_t length)
{
    auto* expr = allocate_expr("cmp");
    nftnl_expr_set_u32(expr, NFTNL_EXPR_CMP_SREG, sreg);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_CMP_OP, op);
    nftnl_expr_set(expr, NFTNL_EXPR_CMP_DATA, data, length);
    nftnl_rule_add_expr(raw, expr);
}

void add_bitwise_expr(
    struct nftnl_rule* raw,
    uint32_t reg,
    const void* mask,
    uint32_t length)
{
    const std::array<uint8_t, 16> zero {};
    auto* expr = allocate_expr("bitwise");
    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_SREG, reg);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_DREG, reg);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_LEN, length);
    nftnl_expr_set(expr, NFTNL_EXPR_BITWISE_MASK, mask, length);
    nftnl_expr_set(expr, NFTNL_EXPR_BITWISE_XOR, zero.data(), length);
    nftnl_rule_add_expr(raw, expr);
}

void add_verdict_expr(struct nftnl_rule* raw, Verdict verdict)
{
    auto* expr = allocate_expr("immediate");
    nftnl_expr_set_u32(expr, NFTNL_EXPR_IMM_DREG, NFT_REG_VERDICT);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_IMM_VERDICT, nft_verdict(verdict));
    nftnl_rule_add_expr(raw, expr);
}

void add_comment(struct nftnl_rule* raw, const std::string& comment)
{
    constexpr uint8_t kRuleCommentType = 0;
    NftUdataPtr udata(nftnl_udata_buf_alloc(NFT_USERDATA_MAXLEN));
    if (!udata) {
        throw Error("nftnl_udata_buf_alloc failed");
    }

    if (!nftnl_udata_put_strz(udata.get(), kRuleCommentType, comment.c_str())) {
        throw Error("rule comment is too large for nftables userdata");
    }

    nftnl_rule_set_data(
        raw,
        NFTNL_RULE_USERDATA,
        nftnl_udata_buf_data(udata.get()),
        nftnl_udata_buf_len(udata.get()));
}

ParsedCidr parse_cidr(const Cidr& cidr)
{
    ParsedCidr parsed;
    parsed.prefix = cidr.prefix;

    if (inet_pton(AF_INET, cidr.address.c_str(), parsed.bytes.data()) == 1) {
        parsed.address_family = AF_INET;
        if (parsed.prefix > 32) {
            throw Error("IPv4 CIDR prefix is larger than 32: " + cidr.address);
        }
        return parsed;
    }

    if (inet_pton(AF_INET6, cidr.address.c_str(), parsed.bytes.data()) == 1) {
        parsed.address_family = AF_INET6;
        if (parsed.prefix > 128) {
            throw Error("IPv6 CIDR prefix is larger than 128: " + cidr.address);
        }
        return parsed;
    }

    throw Error("invalid IP address in CIDR: " + cidr.address);
}

std::array<uint8_t, 16> prefix_mask(int address_family, uint8_t prefix)
{
    const auto bytes = address_family == AF_INET ? 4 : 16;
    std::array<uint8_t, 16> mask {};

    for (int i = 0; i < bytes; ++i) {
        if (prefix >= 8) {
            mask[static_cast<size_t>(i)] = 0xff;
            prefix -= 8;
        } else if (prefix > 0) {
            mask[static_cast<size_t>(i)] = static_cast<uint8_t>(0xff << (8 - prefix));
            prefix = 0;
        }
    }

    return mask;
}

std::array<uint8_t, 16> masked_address(const ParsedCidr& cidr)
{
    const auto bytes = cidr.address_family == AF_INET ? 4 : 16;
    auto mask = prefix_mask(cidr.address_family, cidr.prefix);
    auto out = cidr.bytes;

    for (int i = 0; i < bytes; ++i) {
        out[static_cast<size_t>(i)] &= mask[static_cast<size_t>(i)];
    }

    return out;
}

void add_nfproto_guard(struct nftnl_rule* raw, int address_family)
{
    const uint8_t nfproto = address_family == AF_INET ? NFPROTO_IPV4 : NFPROTO_IPV6;
    const auto reg = NFT_REG_1;
    add_meta_expr(raw, reg, NFT_META_NFPROTO);
    add_cmp_expr(raw, reg, cmp_op_equal(), &nfproto, sizeof(nfproto));
}

void validate_rule_family(Family family, int address_family)
{
    if (family == Family::IPv4 && address_family != AF_INET) {
        throw Error("IPv6 address used in an IPv4 rule");
    }
    if (family == Family::IPv6 && address_family != AF_INET6) {
        throw Error("IPv4 address used in an IPv6 rule");
    }
    if (family == Family::Arp || family == Family::Bridge) {
        throw UnsupportedError("ARP and bridge rule match encoding is not implemented");
    }
}

void add_cidr_match(
    struct nftnl_rule* raw,
    Family family,
    const Cidr& cidr,
    bool source)
{
    const auto parsed = parse_cidr(cidr);
    validate_rule_family(family, parsed.address_family);

    if (family == Family::Inet) {
        add_nfproto_guard(raw, parsed.address_family);
    }

    const auto reg = NFT_REG_1;
    const auto length = parsed.address_family == AF_INET ? 4u : 16u;
    const auto offset = parsed.address_family == AF_INET
        ? (source ? offsetof(struct iphdr, saddr) : offsetof(struct iphdr, daddr))
        : (source ? offsetof(struct ip6_hdr, ip6_src) : offsetof(struct ip6_hdr, ip6_dst));
    const auto mask = prefix_mask(parsed.address_family, parsed.prefix);
    const auto data = masked_address(parsed);

    add_payload_expr(raw, reg, NFT_PAYLOAD_NETWORK_HEADER, static_cast<uint32_t>(offset), length);
    if ((parsed.address_family == AF_INET && parsed.prefix != 32)
        || (parsed.address_family == AF_INET6 && parsed.prefix != 128)) {
        add_bitwise_expr(raw, reg, mask.data(), length);
    }
    add_cmp_expr(raw, reg, cmp_op_equal(), data.data(), length);
}

uint8_t protocol_number(L4Protocol protocol)
{
    switch (protocol) {
    case L4Protocol::Tcp:
        return IPPROTO_TCP;
    case L4Protocol::Udp:
        return IPPROTO_UDP;
    case L4Protocol::Icmp:
        return IPPROTO_ICMP;
    case L4Protocol::Icmpv6:
        return IPPROTO_ICMPV6;
    }
    return IPPROTO_TCP;
}

void validate_transport_family(Family family, L4Protocol protocol)
{
    if (family == Family::IPv4 && protocol == L4Protocol::Icmpv6) {
        throw Error("ICMPv6 protocol used in an IPv4 rule");
    }
    if (family == Family::IPv6 && protocol == L4Protocol::Icmp) {
        throw Error("ICMP protocol used in an IPv6 rule");
    }
    if (family == Family::Arp || family == Family::Bridge) {
        throw UnsupportedError("ARP and bridge transport match encoding is not implemented");
    }
}

void add_protocol_match(
    struct nftnl_rule* raw,
    Family family,
    L4Protocol protocol)
{
    validate_transport_family(family, protocol);

    const auto reg = NFT_REG_1;
    const auto proto = protocol_number(protocol);

    if (family == Family::IPv4) {
        add_payload_expr(raw, reg, NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct iphdr, protocol), sizeof(proto));
    } else if (family == Family::IPv6) {
        add_payload_expr(raw, reg, NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct ip6_hdr, ip6_nxt), sizeof(proto));
    } else {
        add_meta_expr(raw, reg, NFT_META_L4PROTO);
    }

    add_cmp_expr(raw, reg, cmp_op_equal(), &proto, sizeof(proto));
}

void add_port_cmp(
    struct nftnl_rule* raw,
    uint32_t reg,
    const PortRange& range)
{
    if (range.first > range.last) {
        throw Error("invalid port range: first port is greater than last port");
    }

    const uint16_t first = htons(range.first);
    const uint16_t last = htons(range.last);

    if (range.first == range.last) {
        add_cmp_expr(raw, reg, cmp_op_equal(), &first, sizeof(first));
    } else {
        add_cmp_expr(raw, reg, cmp_op_greater_equal(), &first, sizeof(first));
        add_cmp_expr(raw, reg, cmp_op_less_equal(), &last, sizeof(last));
    }
}

void add_port_match(
    struct nftnl_rule* raw,
    const PortRange& range,
    bool source)
{
    const auto reg = NFT_REG_1;
    add_payload_expr(raw, reg, NFT_PAYLOAD_TRANSPORT_HEADER, source ? 0u : 2u, sizeof(uint16_t));
    add_port_cmp(raw, reg, range);
}

void add_ip_match(
    struct nftnl_rule* raw,
    Family family,
    const IpMatch& match)
{
    if (match.source) {
        add_cidr_match(raw, family, *match.source, true);
    }
    if (match.destination) {
        add_cidr_match(raw, family, *match.destination, false);
    }
}

void add_transport_match(
    struct nftnl_rule* raw,
    Family family,
    const TransportMatch& match)
{
    add_protocol_match(raw, family, match.protocol);

    if ((match.source_port || match.destination_port)
        && match.protocol != L4Protocol::Tcp
        && match.protocol != L4Protocol::Udp) {
        throw UnsupportedError("port matching is only supported for TCP and UDP");
    }

    if (match.source_port) {
        add_port_match(raw, *match.source_port, true);
    }
    if (match.destination_port) {
        add_port_match(raw, *match.destination_port, false);
    }
}

void add_matches(struct nftnl_rule* raw, const Rule& rule)
{
    for (const auto& match : rule.matches) {
        std::visit(
            [&](const auto& typed_match) {
                using T = std::decay_t<decltype(typed_match)>;
                if constexpr (std::is_same_v<T, IpMatch>) {
                    add_ip_match(raw, rule.family, typed_match);
                } else if constexpr (std::is_same_v<T, TransportMatch>) {
                    add_transport_match(raw, rule.family, typed_match);
                }
            },
            match);
    }
}

void create_table(const Table& table)
{
    struct nftnl_table* raw = nftnl_table_alloc();
    if (raw == nullptr) {
        throw Error("nftnl_table_alloc failed");
    }

    nftnl_table_set_str(raw, NFTNL_TABLE_NAME, table.name.c_str());
    nftnl_table_set_u32(raw, NFTNL_TABLE_FAMILY, nft_family(table.family));

    send_one(
        "create table " + to_string(table.family) + " " + table.name,
        [&](char* buffer, uint32_t sequence) {
            return nftnl_table_nlmsg_build_hdr(
                buffer,
                NFT_MSG_NEWTABLE,
                nft_family(table.family),
                NLM_F_CREATE | NLM_F_ACK,
                sequence);
        },
        [&](struct nlmsghdr* nlh) {
            nftnl_table_nlmsg_build_payload(nlh, raw);
        });
    nftnl_table_free(raw);
}

void create_chain(const Chain& chain)
{
    struct nftnl_chain* raw = nftnl_chain_alloc();
    if (raw == nullptr) {
        throw Error("nftnl_chain_alloc failed");
    }

    nftnl_chain_set_str(raw, NFTNL_CHAIN_TABLE, chain.table.c_str());
    nftnl_chain_set_str(raw, NFTNL_CHAIN_NAME, chain.name.c_str());
    nftnl_chain_set_u32(raw, NFTNL_CHAIN_FAMILY, nft_family(chain.family));

    if (chain.type) {
        nftnl_chain_set_str(raw, NFTNL_CHAIN_TYPE, to_string(*chain.type).c_str());
    }
    if (chain.hook) {
        nftnl_chain_set_u32(raw, NFTNL_CHAIN_HOOKNUM, nft_hook(*chain.hook));
    }
    if (chain.priority) {
        nftnl_chain_set_s32(raw, NFTNL_CHAIN_PRIO, *chain.priority);
    }
    if (chain.policy) {
        nftnl_chain_set_u32(raw, NFTNL_CHAIN_POLICY, nft_policy(*chain.policy));
    }

    send_one(
        "create chain " + to_string(chain.family) + " " + chain.table + " " + chain.name,
        [&](char* buffer, uint32_t sequence) {
            return nftnl_chain_nlmsg_build_hdr(
                buffer,
                NFT_MSG_NEWCHAIN,
                nft_family(chain.family),
                NLM_F_CREATE | NLM_F_ACK,
                sequence);
        },
        [&](struct nlmsghdr* nlh) {
            nftnl_chain_nlmsg_build_payload(nlh, raw);
        });
    nftnl_chain_free(raw);
}

NftRulePtr build_rule(const Rule& rule)
{
    if (rule.table.empty() || rule.chain.empty()) {
        throw Error("rule table and chain must be set");
    }

    NftRulePtr raw(nftnl_rule_alloc());
    if (raw == nullptr) {
        throw Error("nftnl_rule_alloc failed");
    }

    nftnl_rule_set_str(raw.get(), NFTNL_RULE_TABLE, rule.table.c_str());
    nftnl_rule_set_str(raw.get(), NFTNL_RULE_CHAIN, rule.chain.c_str());
    nftnl_rule_set_u32(raw.get(), NFTNL_RULE_FAMILY, nft_family(rule.family));

    if (rule.handle) {
        nftnl_rule_set_u64(raw.get(), NFTNL_RULE_HANDLE, *rule.handle);
    }
    if (rule.comment) {
        add_comment(raw.get(), *rule.comment);
    }

    add_matches(raw.get(), rule);
    add_verdict_expr(raw.get(), rule.verdict);

    return raw;
}

void create_rule(const Rule& rule)
{
    auto raw = build_rule(rule);

    send_one(
        "create rule " + to_string(rule.family) + " " + rule.table + " " + rule.chain,
        [&](char* buffer, uint32_t sequence) {
            return nftnl_rule_nlmsg_build_hdr(
                buffer,
                NFT_MSG_NEWRULE,
                nft_family(rule.family),
                NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
                sequence);
        },
        [&](struct nlmsghdr* nlh) {
            nftnl_rule_nlmsg_build_payload(nlh, raw.get());
        });
}

void validate_supported(const Ruleset& ruleset)
{
    for (const auto& rule : ruleset.rules) {
        (void)build_rule(rule);
    }
}

Family parse_family(uint32_t family)
{
    switch (family) {
    case NFPROTO_INET:
        return Family::Inet;
    case NFPROTO_IPV4:
        return Family::IPv4;
    case NFPROTO_IPV6:
        return Family::IPv6;
    case NFPROTO_BRIDGE:
        return Family::Bridge;
    case NFPROTO_ARP:
        return Family::Arp;
    default:
        return Family::Inet;
    }
}

Rule parse_rule(const struct nlmsghdr* nlh)
{
    Rule out;
    struct nftnl_rule* raw = nftnl_rule_alloc();
    if (raw == nullptr) {
        throw Error("nftnl_rule_alloc failed");
    }

    if (nftnl_rule_nlmsg_parse(nlh, raw) < 0) {
        nftnl_rule_free(raw);
        throw SystemError("nftnl_rule_nlmsg_parse", errno);
    }

    if (nftnl_rule_is_set(raw, NFTNL_RULE_TABLE)) {
        out.table = nftnl_rule_get_str(raw, NFTNL_RULE_TABLE);
    }
    if (nftnl_rule_is_set(raw, NFTNL_RULE_CHAIN)) {
        out.chain = nftnl_rule_get_str(raw, NFTNL_RULE_CHAIN);
    }
    if (nftnl_rule_is_set(raw, NFTNL_RULE_HANDLE)) {
        out.handle = nftnl_rule_get_u64(raw, NFTNL_RULE_HANDLE);
    }
    if (nftnl_rule_is_set(raw, NFTNL_RULE_FAMILY)) {
        out.family = parse_family(nftnl_rule_get_u32(raw, NFTNL_RULE_FAMILY));
    }

    nftnl_rule_free(raw);
    return out;
}

int rule_list_callback(const struct nlmsghdr* nlh, void* data)
{
    auto* rules = static_cast<std::vector<Rule>*>(data);
    rules->push_back(parse_rule(nlh));
    return MNL_CB_OK;
}

int event_callback(const struct nlmsghdr* nlh, void* data)
{
    auto* handler = static_cast<ChangeHandler*>(data);
    RuleChange change;

    const auto type = NFNL_MSG_TYPE(nlh->nlmsg_type);
    if (type == NFT_MSG_NEWRULE) {
        change.kind = ChangeKind::Created;
        change.rule = parse_rule(nlh);
    } else if (type == NFT_MSG_DELRULE) {
        change.kind = ChangeKind::Deleted;
        change.rule = parse_rule(nlh);
    } else {
        change.kind = ChangeKind::Unknown;
    }

    (*handler)(change);
    return MNL_CB_OK;
}

} // namespace

class NftBackend final : public FirewallBackend {
public:
    ~NftBackend() override
    {
        stop_watch();
    }

    void apply(const Ruleset& ruleset) override
    {
        validate_supported(ruleset);

        for (const auto& table : ruleset.tables) {
            create_table(table);
        }
        for (const auto& chain : ruleset.chains) {
            create_chain(chain);
        }
        for (const auto& rule : ruleset.rules) {
            create_rule(rule);
        }
    }

    std::vector<Rule> read(const RulesetSelector& selector) override
    {
        std::vector<Rule> rules;
        const auto family = selector.family.value_or(Family::Inet);
        const auto sequence = linux_backend::next_sequence();

        char buffer[MNL_SOCKET_BUFFER_SIZE];
        auto* nlh = nftnl_rule_nlmsg_build_hdr(
            buffer,
            NFT_MSG_GETRULE,
            nft_family(family),
            NLM_F_DUMP | NLM_F_ACK,
            sequence);

        if (selector.table || selector.chain) {
            struct nftnl_rule* raw = nftnl_rule_alloc();
            if (raw == nullptr) {
                throw Error("nftnl_rule_alloc failed");
            }
            nftnl_rule_set_u32(raw, NFTNL_RULE_FAMILY, nft_family(family));
            if (selector.table) {
                nftnl_rule_set_str(raw, NFTNL_RULE_TABLE, selector.table->c_str());
            }
            if (selector.chain) {
                nftnl_rule_set_str(raw, NFTNL_RULE_CHAIN, selector.chain->c_str());
            }
            nftnl_rule_nlmsg_build_payload(nlh, raw);
            nftnl_rule_free(raw);
        }

        NetlinkSocket socket;
        socket.bind();
        socket.send(nlh, nlh->nlmsg_len);

        while (true) {
            const auto response = socket.receive();
            const int ret = mnl_cb_run(
                response.data(),
                response.size(),
                sequence,
                socket.port_id(),
                rule_list_callback,
                &rules);
            if (ret <= MNL_CB_STOP) {
                break;
            }
        }

        return rules;
    }

    void watch(const WatchOptions& options, const ChangeHandler& handler) override
    {
        stop_watch();
        watching_.store(true);
        watch_thread_ = std::thread([this, options, handler] {
            NetlinkSocket socket;
            const unsigned int groups = 1u << (NFNLGRP_NFTABLES - 1);
            socket.bind(groups);
            socket.set_receive_timeout(options.poll_timeout);

            while (watching_.load()) {
                const auto response = socket.receive();
                if (response.empty()) {
                    continue;
                }
                (void)mnl_cb_run(
                    response.data(),
                    response.size(),
                    0,
                    socket.port_id(),
                    event_callback,
                    const_cast<ChangeHandler*>(&handler));
            }
        });
    }

    void stop_watch() override
    {
        watching_.store(false);
        if (watch_thread_.joinable()) {
            watch_thread_.join();
        }
    }

private:
    std::atomic_bool watching_{false};
    std::thread watch_thread_;
};

std::unique_ptr<FirewallBackend> make_default_backend()
{
    return std::make_unique<NftBackend>();
}

} // namespace custom_firewall
