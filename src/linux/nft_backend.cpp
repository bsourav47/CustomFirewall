#include "backend.hpp"

#include "custom_firewall/error.hpp"
#include "nft_netlink.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <thread>

#include <libmnl/libmnl.h>
#include <libnftnl/chain.h>
#include <libnftnl/rule.h>
#include <libnftnl/table.h>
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

void send_one(struct nlmsghdr* nlh, uint32_t sequence)
{
    NetlinkSocket socket;
    socket.bind();
    socket.send(nlh, nlh->nlmsg_len);
    linux_backend::check_ack(socket, sequence);
}

void create_table(const Table& table)
{
    struct nftnl_table* raw = nftnl_table_alloc();
    if (raw == nullptr) {
        throw Error("nftnl_table_alloc failed");
    }

    nftnl_table_set_str(raw, NFTNL_TABLE_NAME, table.name.c_str());
    nftnl_table_set_u32(raw, NFTNL_TABLE_FAMILY, nft_family(table.family));

    char buffer[MNL_SOCKET_BUFFER_SIZE];
    const auto sequence = linux_backend::next_sequence();
    auto* nlh = nftnl_nlmsg_build_hdr(
        buffer,
        NFT_MSG_NEWTABLE,
        nft_family(table.family),
        NLM_F_CREATE | NLM_F_ACK,
        sequence);
    nftnl_table_nlmsg_build_payload(nlh, raw);
    nftnl_table_free(raw);
    send_one(nlh, sequence);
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

    char buffer[MNL_SOCKET_BUFFER_SIZE];
    const auto sequence = linux_backend::next_sequence();
    auto* nlh = nftnl_nlmsg_build_hdr(
        buffer,
        NFT_MSG_NEWCHAIN,
        nft_family(chain.family),
        NLM_F_CREATE | NLM_F_ACK,
        sequence);
    nftnl_chain_nlmsg_build_payload(nlh, raw);
    nftnl_chain_free(raw);
    send_one(nlh, sequence);
}

void create_rule(const Rule& rule)
{
    (void)rule;
    throw UnsupportedError("rule expression encoding is not implemented yet");
}

void validate_supported(const Ruleset& ruleset)
{
    for (const auto& rule : ruleset.rules) {
        (void)nft_verdict(rule.verdict);
        throw UnsupportedError("rule expression encoding is not implemented yet");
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
        auto* nlh = nftnl_nlmsg_build_hdr(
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
