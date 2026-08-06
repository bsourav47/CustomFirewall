#include "cfw/firewall.h"

#include <arpa/inet.h>
#include <errno.h>
#include <libmnl/libmnl.h>
#include <libnftnl/chain.h>
#include <libnftnl/expr.h>
#include <libnftnl/rule.h>
#include <libnftnl/table.h>
#include <libnftnl/udata.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static char g_error[256];
static int g_last_errno;
static volatile sig_atomic_t g_monitor_running = 1;

const char* cfw_last_error(void)
{
    return g_error;
}

static int fail_msg(const char* format, ...)
{
    g_last_errno = 0;

    va_list args;
    va_start(args, format);
    vsnprintf(g_error, sizeof(g_error), format, args);
    va_end(args);
    return -1;
}

static int fail_errno(const char* operation)
{
    g_last_errno = errno;
    snprintf(g_error, sizeof(g_error), "%s: %s", operation, strerror(errno));
    return -1;
}

static int last_errno_is(int value)
{
    return g_last_errno == value;
}

const char* cfw_family_name(cfw_family_t family)
{
    switch (family) {
    case CFW_FAMILY_INET:
        return "inet";
    case CFW_FAMILY_IPV4:
        return "ip";
    case CFW_FAMILY_IPV6:
        return "ip6";
    }
    return "unknown";
}

const char* cfw_change_kind_name(cfw_change_kind_t kind)
{
    switch (kind) {
    case CFW_CHANGE_CREATED:
        return "created";
    case CFW_CHANGE_DELETED:
        return "deleted";
    }
    return "unknown";
}

static uint8_t nft_family(cfw_family_t family)
{
    switch (family) {
    case CFW_FAMILY_INET:
        return NFPROTO_INET;
    case CFW_FAMILY_IPV4:
        return NFPROTO_IPV4;
    case CFW_FAMILY_IPV6:
        return NFPROTO_IPV6;
    }
    return NFPROTO_INET;
}

static cfw_family_t parse_family(uint32_t family)
{
    switch (family) {
    case NFPROTO_INET:
        return CFW_FAMILY_INET;
    case NFPROTO_IPV4:
        return CFW_FAMILY_IPV4;
    case NFPROTO_IPV6:
        return CFW_FAMILY_IPV6;
    default:
        return CFW_FAMILY_INET;
    }
}

static int nft_hook(cfw_hook_t hook)
{
    switch (hook) {
    case CFW_HOOK_PREROUTING:
        return NF_INET_PRE_ROUTING;
    case CFW_HOOK_INPUT:
        return NF_INET_LOCAL_IN;
    case CFW_HOOK_FORWARD:
        return NF_INET_FORWARD;
    case CFW_HOOK_OUTPUT:
        return NF_INET_LOCAL_OUT;
    case CFW_HOOK_POSTROUTING:
        return NF_INET_POST_ROUTING;
    }
    return NF_INET_LOCAL_IN;
}

static uint32_t nft_policy(cfw_policy_t policy)
{
    return policy == CFW_POLICY_DROP ? NF_DROP : NF_ACCEPT;
}

static uint32_t nft_verdict(cfw_verdict_t verdict)
{
    return verdict == CFW_VERDICT_DROP ? NF_DROP : NF_ACCEPT;
}

static uint32_t next_sequence(void)
{
    static uint32_t sequence = 0;
    if (sequence == 0) {
        sequence = (uint32_t)time(NULL);
    }
    return ++sequence;
}

static int recv_ack(struct mnl_socket* socket, uint32_t sequence)
{
    char buffer[MNL_SOCKET_BUFFER_SIZE];
    const unsigned int port_id = mnl_socket_get_portid(socket);
    int ret;

    do {
        ret = mnl_socket_recvfrom(socket, buffer, sizeof(buffer));
        if (ret < 0) {
            return fail_errno("mnl_socket_recvfrom");
        }

        ret = mnl_cb_run(buffer, (size_t)ret, sequence, port_id, NULL, NULL);
        if (ret < 0) {
            return fail_errno("netlink ack");
        }
    } while (ret > MNL_CB_STOP);

    return 0;
}

typedef struct cfw_batch_message {
    struct nlmsghdr* (*build_header)(char* buffer, uint32_t sequence, void* user_data);
    void (*build_payload)(struct nlmsghdr* nlh, void* user_data);
    void* user_data;
} cfw_batch_message_t;

static int send_one(const char* operation, const cfw_batch_message_t* message)
{
    char buffer[MNL_SOCKET_BUFFER_SIZE];
    struct mnl_nlmsg_batch* batch;
    struct mnl_socket* socket;
    uint32_t sequence = next_sequence();
    uint32_t operation_sequence;
    struct nlmsghdr* nlh;
    int ret;

    batch = mnl_nlmsg_batch_start(buffer, sizeof(buffer));
    nftnl_batch_begin((char*)mnl_nlmsg_batch_current(batch), sequence++);
    mnl_nlmsg_batch_next(batch);

    operation_sequence = sequence++;
    nlh = message->build_header((char*)mnl_nlmsg_batch_current(batch), operation_sequence, message->user_data);
    message->build_payload(nlh, message->user_data);
    mnl_nlmsg_batch_next(batch);

    nftnl_batch_end((char*)mnl_nlmsg_batch_current(batch), sequence++);
    mnl_nlmsg_batch_next(batch);

    socket = mnl_socket_open(NETLINK_NETFILTER);
    if (socket == NULL) {
        mnl_nlmsg_batch_stop(batch);
        return fail_errno("mnl_socket_open");
    }

    if (mnl_socket_bind(socket, 0, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(socket);
        mnl_nlmsg_batch_stop(batch);
        return fail_errno("mnl_socket_bind");
    }

    if (mnl_socket_sendto(socket, mnl_nlmsg_batch_head(batch), mnl_nlmsg_batch_size(batch)) < 0) {
        mnl_socket_close(socket);
        mnl_nlmsg_batch_stop(batch);
        return fail_errno(operation);
    }

    ret = recv_ack(socket, operation_sequence);
    if (ret < 0) {
        char ack_error[sizeof(g_error)];
        snprintf(ack_error, sizeof(ack_error), "%s", g_error);
        fail_msg("%s: %s", operation, ack_error);
    }

    mnl_socket_close(socket);
    mnl_nlmsg_batch_stop(batch);
    return ret;
}

static struct nftnl_expr* alloc_expr(const char* name)
{
    struct nftnl_expr* expr = nftnl_expr_alloc(name);
    if (expr == NULL) {
        fail_msg("nftnl_expr_alloc failed for %s", name);
    }
    return expr;
}

static int add_payload_expr(struct nftnl_rule* rule, uint32_t base, uint32_t offset, uint32_t length)
{
    struct nftnl_expr* expr = alloc_expr("payload");
    if (expr == NULL) {
        return -1;
    }

    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_BASE, base);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_DREG, NFT_REG_1);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_OFFSET, offset);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_PAYLOAD_LEN, length);
    nftnl_rule_add_expr(rule, expr);
    return 0;
}

static int add_meta_expr(struct nftnl_rule* rule, uint32_t key)
{
    struct nftnl_expr* expr = alloc_expr("meta");
    if (expr == NULL) {
        return -1;
    }

    nftnl_expr_set_u32(expr, NFTNL_EXPR_META_KEY, key);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_META_DREG, NFT_REG_1);
    nftnl_rule_add_expr(rule, expr);
    return 0;
}

static int add_cmp_expr(struct nftnl_rule* rule, uint32_t op, const void* data, uint32_t length)
{
    struct nftnl_expr* expr = alloc_expr("cmp");
    if (expr == NULL) {
        return -1;
    }

    nftnl_expr_set_u32(expr, NFTNL_EXPR_CMP_SREG, NFT_REG_1);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_CMP_OP, op);
    nftnl_expr_set(expr, NFTNL_EXPR_CMP_DATA, data, length);
    nftnl_rule_add_expr(rule, expr);
    return 0;
}

static int add_bitwise_expr(struct nftnl_rule* rule, const void* mask, uint32_t length)
{
    static const uint8_t zero[16] = {0};
    struct nftnl_expr* expr = alloc_expr("bitwise");
    if (expr == NULL) {
        return -1;
    }

    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_SREG, NFT_REG_1);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_DREG, NFT_REG_1);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_BITWISE_LEN, length);
    nftnl_expr_set(expr, NFTNL_EXPR_BITWISE_MASK, mask, length);
    nftnl_expr_set(expr, NFTNL_EXPR_BITWISE_XOR, zero, length);
    nftnl_rule_add_expr(rule, expr);
    return 0;
}

static int add_verdict_expr(struct nftnl_rule* rule, cfw_verdict_t verdict)
{
    struct nftnl_expr* expr = alloc_expr("immediate");
    if (expr == NULL) {
        return -1;
    }

    nftnl_expr_set_u32(expr, NFTNL_EXPR_IMM_DREG, NFT_REG_VERDICT);
    nftnl_expr_set_u32(expr, NFTNL_EXPR_IMM_VERDICT, nft_verdict(verdict));
    nftnl_rule_add_expr(rule, expr);
    return 0;
}

static int add_comment(struct nftnl_rule* rule, const char* comment)
{
    struct nftnl_udata_buf* udata;

    if (comment == NULL) {
        return 0;
    }

    udata = nftnl_udata_buf_alloc(NFT_USERDATA_MAXLEN);
    if (udata == NULL) {
        return fail_msg("nftnl_udata_buf_alloc failed");
    }

    if (!nftnl_udata_put_strz(udata, 0, comment)) {
        nftnl_udata_buf_free(udata);
        return fail_msg("rule comment is too large");
    }

    nftnl_rule_set_data(rule, NFTNL_RULE_USERDATA, nftnl_udata_buf_data(udata), nftnl_udata_buf_len(udata));
    nftnl_udata_buf_free(udata);
    return 0;
}

static int parse_cidr(const cfw_cidr_t* cidr, int* address_family, uint8_t bytes[16])
{
    memset(bytes, 0, 16);

    if (cidr == NULL) {
        return fail_msg("missing CIDR");
    }
    if (inet_pton(AF_INET, cidr->address, bytes) == 1) {
        if (cidr->prefix > 32) {
            return fail_msg("IPv4 prefix is larger than 32");
        }
        *address_family = AF_INET;
        return 0;
    }
    if (inet_pton(AF_INET6, cidr->address, bytes) == 1) {
        if (cidr->prefix > 128) {
            return fail_msg("IPv6 prefix is larger than 128");
        }
        *address_family = AF_INET6;
        return 0;
    }

    return fail_msg("invalid CIDR address: %s", cidr->address);
}

static void make_mask(int address_family, uint8_t prefix, uint8_t mask[16])
{
    int bytes = address_family == AF_INET ? 4 : 16;
    int i;

    memset(mask, 0, 16);
    for (i = 0; i < bytes; ++i) {
        if (prefix >= 8) {
            mask[i] = 0xff;
            prefix -= 8;
        } else if (prefix > 0) {
            mask[i] = (uint8_t)(0xff << (8 - prefix));
            prefix = 0;
        }
    }
}

static int validate_family(cfw_family_t family, int address_family)
{
    if (family == CFW_FAMILY_IPV4 && address_family != AF_INET) {
        return fail_msg("IPv6 CIDR used in IPv4 rule");
    }
    if (family == CFW_FAMILY_IPV6 && address_family != AF_INET6) {
        return fail_msg("IPv4 CIDR used in IPv6 rule");
    }
    return 0;
}

static int add_cidr_match(struct nftnl_rule* rule, cfw_family_t family, const cfw_cidr_t* cidr, int source)
{
    uint8_t address[16];
    uint8_t mask[16];
    uint8_t data[16];
    int address_family;
    uint32_t length;
    uint32_t offset;
    int i;

    if (parse_cidr(cidr, &address_family, address) < 0 || validate_family(family, address_family) < 0) {
        return -1;
    }

    if (family == CFW_FAMILY_INET) {
        uint8_t nfproto = address_family == AF_INET ? NFPROTO_IPV4 : NFPROTO_IPV6;
        if (add_meta_expr(rule, NFT_META_NFPROTO) < 0 || add_cmp_expr(rule, NFT_CMP_EQ, &nfproto, sizeof(nfproto)) < 0) {
            return -1;
        }
    }

    length = address_family == AF_INET ? 4u : 16u;
    offset = address_family == AF_INET
        ? (uint32_t)(source ? offsetof(struct iphdr, saddr) : offsetof(struct iphdr, daddr))
        : (uint32_t)(source ? offsetof(struct ip6_hdr, ip6_src) : offsetof(struct ip6_hdr, ip6_dst));

    make_mask(address_family, cidr->prefix, mask);
    memcpy(data, address, sizeof(data));
    for (i = 0; i < (int)length; ++i) {
        data[i] &= mask[i];
    }

    if (add_payload_expr(rule, NFT_PAYLOAD_NETWORK_HEADER, offset, length) < 0) {
        return -1;
    }
    if ((address_family == AF_INET && cidr->prefix != 32) || (address_family == AF_INET6 && cidr->prefix != 128)) {
        if (add_bitwise_expr(rule, mask, length) < 0) {
            return -1;
        }
    }
    return add_cmp_expr(rule, NFT_CMP_EQ, data, length);
}

static uint8_t protocol_number(cfw_l4_protocol_t protocol)
{
    switch (protocol) {
    case CFW_L4_TCP:
        return IPPROTO_TCP;
    case CFW_L4_UDP:
        return IPPROTO_UDP;
    case CFW_L4_ICMP:
        return IPPROTO_ICMP;
    case CFW_L4_ICMPV6:
        return IPPROTO_ICMPV6;
    }
    return IPPROTO_TCP;
}

static int add_protocol_match(struct nftnl_rule* rule, cfw_family_t family, cfw_l4_protocol_t protocol)
{
    uint8_t proto = protocol_number(protocol);

    if (family == CFW_FAMILY_IPV4 && protocol == CFW_L4_ICMPV6) {
        return fail_msg("ICMPv6 used in IPv4 rule");
    }
    if (family == CFW_FAMILY_IPV6 && protocol == CFW_L4_ICMP) {
        return fail_msg("ICMP used in IPv6 rule");
    }

    if (family == CFW_FAMILY_IPV4) {
        if (add_payload_expr(rule, NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct iphdr, protocol), sizeof(proto)) < 0) {
            return -1;
        }
    } else if (family == CFW_FAMILY_IPV6) {
        if (add_payload_expr(rule, NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct ip6_hdr, ip6_nxt), sizeof(proto)) < 0) {
            return -1;
        }
    } else if (add_meta_expr(rule, NFT_META_L4PROTO) < 0) {
        return -1;
    }

    return add_cmp_expr(rule, NFT_CMP_EQ, &proto, sizeof(proto));
}

static int add_port_match(struct nftnl_rule* rule, const cfw_port_range_t* range, int source)
{
    uint16_t first;
    uint16_t last;

    if (range == NULL) {
        return 0;
    }
    if (range->first > range->last) {
        return fail_msg("invalid port range");
    }

    if (add_payload_expr(rule, NFT_PAYLOAD_TRANSPORT_HEADER, source ? 0u : 2u, sizeof(uint16_t)) < 0) {
        return -1;
    }

    first = htons(range->first);
    last = htons(range->last);
    if (range->first == range->last) {
        return add_cmp_expr(rule, NFT_CMP_EQ, &first, sizeof(first));
    }

    return add_cmp_expr(rule, NFT_CMP_GTE, &first, sizeof(first)) < 0
        ? -1
        : add_cmp_expr(rule, NFT_CMP_LTE, &last, sizeof(last));
}

static int build_rule(struct nftnl_rule* raw, const cfw_rule_t* rule)
{
    if (rule == NULL || rule->table == NULL || rule->chain == NULL) {
        return fail_msg("rule, table, and chain must be set");
    }

    nftnl_rule_set_str(raw, NFTNL_RULE_TABLE, rule->table);
    nftnl_rule_set_str(raw, NFTNL_RULE_CHAIN, rule->chain);
    nftnl_rule_set_u32(raw, NFTNL_RULE_FAMILY, nft_family(rule->family));

    if (add_comment(raw, rule->comment) < 0) {
        return -1;
    }
    if (rule->source != NULL && add_cidr_match(raw, rule->family, rule->source, 1) < 0) {
        return -1;
    }
    if (rule->destination != NULL && add_cidr_match(raw, rule->family, rule->destination, 0) < 0) {
        return -1;
    }
    if (rule->has_protocol && add_protocol_match(raw, rule->family, rule->protocol) < 0) {
        return -1;
    }
    if ((rule->source_port != NULL || rule->destination_port != NULL)
        && (!rule->has_protocol || (rule->protocol != CFW_L4_TCP && rule->protocol != CFW_L4_UDP))) {
        return fail_msg("port matching requires TCP or UDP protocol");
    }
    if (add_port_match(raw, rule->source_port, 1) < 0 || add_port_match(raw, rule->destination_port, 0) < 0) {
        return -1;
    }

    return add_verdict_expr(raw, rule->verdict);
}

typedef struct table_context {
    cfw_family_t family;
    const char* table;
    struct nftnl_table* raw;
} table_context_t;

static struct nlmsghdr* build_table_header(char* buffer, uint32_t sequence, void* user_data)
{
    table_context_t* ctx = (table_context_t*)user_data;
    return nftnl_table_nlmsg_build_hdr(buffer, NFT_MSG_NEWTABLE, nft_family(ctx->family), NLM_F_CREATE | NLM_F_ACK, sequence);
}

static void build_table_payload(struct nlmsghdr* nlh, void* user_data)
{
    table_context_t* ctx = (table_context_t*)user_data;
    nftnl_table_nlmsg_build_payload(nlh, ctx->raw);
}

int cfw_create_table(cfw_family_t family, const char* table)
{
    table_context_t ctx;
    cfw_batch_message_t message;

    ctx.family = family;
    ctx.table = table;
    ctx.raw = nftnl_table_alloc();
    if (ctx.raw == NULL) {
        return fail_msg("nftnl_table_alloc failed");
    }

    nftnl_table_set_str(ctx.raw, NFTNL_TABLE_NAME, table);
    nftnl_table_set_u32(ctx.raw, NFTNL_TABLE_FAMILY, nft_family(family));

    message.build_header = build_table_header;
    message.build_payload = build_table_payload;
    message.user_data = &ctx;

    {
        char operation[128];
        int ret;
        snprintf(operation, sizeof(operation), "create table %s %s", cfw_family_name(family), table);
        ret = send_one(operation, &message);
        nftnl_table_free(ctx.raw);
        return ret;
    }
}

typedef struct chain_context {
    cfw_family_t family;
    const char* table;
    const char* chain;
    cfw_hook_t hook;
    int priority;
    cfw_policy_t policy;
    struct nftnl_chain* raw;
} chain_context_t;

static struct nlmsghdr* build_chain_header(char* buffer, uint32_t sequence, void* user_data)
{
    chain_context_t* ctx = (chain_context_t*)user_data;
    return nftnl_chain_nlmsg_build_hdr(buffer, NFT_MSG_NEWCHAIN, nft_family(ctx->family), NLM_F_CREATE | NLM_F_ACK, sequence);
}

static void build_chain_payload(struct nlmsghdr* nlh, void* user_data)
{
    chain_context_t* ctx = (chain_context_t*)user_data;
    nftnl_chain_nlmsg_build_payload(nlh, ctx->raw);
}

int cfw_create_base_chain(
    cfw_family_t family,
    const char* table,
    const char* chain,
    cfw_hook_t hook,
    int priority,
    cfw_policy_t policy)
{
    chain_context_t ctx;
    cfw_batch_message_t message;
    char operation[160];
    int ret;

    ctx.family = family;
    ctx.table = table;
    ctx.chain = chain;
    ctx.hook = hook;
    ctx.priority = priority;
    ctx.policy = policy;
    ctx.raw = nftnl_chain_alloc();
    if (ctx.raw == NULL) {
        return fail_msg("nftnl_chain_alloc failed");
    }

    nftnl_chain_set_str(ctx.raw, NFTNL_CHAIN_TABLE, table);
    nftnl_chain_set_str(ctx.raw, NFTNL_CHAIN_NAME, chain);
    nftnl_chain_set_u32(ctx.raw, NFTNL_CHAIN_FAMILY, nft_family(family));
    nftnl_chain_set_str(ctx.raw, NFTNL_CHAIN_TYPE, "filter");
    nftnl_chain_set_u32(ctx.raw, NFTNL_CHAIN_HOOKNUM, nft_hook(hook));
    nftnl_chain_set_s32(ctx.raw, NFTNL_CHAIN_PRIO, priority);
    nftnl_chain_set_u32(ctx.raw, NFTNL_CHAIN_POLICY, nft_policy(policy));

    message.build_header = build_chain_header;
    message.build_payload = build_chain_payload;
    message.user_data = &ctx;

    snprintf(operation, sizeof(operation), "create chain %s %s %s", cfw_family_name(family), table, chain);
    ret = send_one(operation, &message);
    nftnl_chain_free(ctx.raw);
    return ret;
}

typedef struct rule_context {
    const cfw_rule_t* rule;
    struct nftnl_rule* raw;
} rule_context_t;

static struct nlmsghdr* build_rule_header(char* buffer, uint32_t sequence, void* user_data)
{
    rule_context_t* ctx = (rule_context_t*)user_data;
    return nftnl_rule_nlmsg_build_hdr(
        buffer,
        NFT_MSG_NEWRULE,
        nft_family(ctx->rule->family),
        NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
        sequence);
}

static void build_rule_payload(struct nlmsghdr* nlh, void* user_data)
{
    rule_context_t* ctx = (rule_context_t*)user_data;
    nftnl_rule_nlmsg_build_payload(nlh, ctx->raw);
}

int cfw_add_rule(const cfw_rule_t* rule)
{
    rule_context_t ctx;
    cfw_batch_message_t message;
    char operation[160];
    int ret;

    ctx.rule = rule;
    ctx.raw = nftnl_rule_alloc();
    if (ctx.raw == NULL) {
        return fail_msg("nftnl_rule_alloc failed");
    }
    if (build_rule(ctx.raw, rule) < 0) {
        nftnl_rule_free(ctx.raw);
        return -1;
    }

    message.build_header = build_rule_header;
    message.build_payload = build_rule_payload;
    message.user_data = &ctx;

    snprintf(operation, sizeof(operation), "create rule %s %s %s", cfw_family_name(rule->family), rule->table, rule->chain);
    ret = send_one(operation, &message);
    nftnl_rule_free(ctx.raw);
    return ret;
}

int cfw_apply_rule(const cfw_rule_t* rule, const cfw_apply_options_t* options)
{
    cfw_apply_options_t defaults;

    if (rule == NULL) {
        return fail_msg("rule must be set");
    }

    if (options == NULL) {
        memset(&defaults, 0, sizeof(defaults));
        defaults.chain_hook = CFW_HOOK_INPUT;
        defaults.chain_priority = 0;
        defaults.chain_policy = CFW_POLICY_ACCEPT;
        options = &defaults;
    }

    if (options->ensure_table) {
        if (cfw_create_table(rule->family, rule->table) < 0 && !last_errno_is(EEXIST)) {
            return -1;
        }
    }

    if (options->ensure_chain) {
        if (cfw_create_base_chain(
                rule->family,
                rule->table,
                rule->chain,
                options->chain_hook,
                options->chain_priority,
                options->chain_policy) < 0
            && !last_errno_is(EEXIST)) {
            return -1;
        }
    }

    return cfw_add_rule(rule);
}

typedef struct read_context {
    const char* table;
    const char* chain;
} read_context_t;

static int read_rule_callback(const struct nlmsghdr* nlh, void* data)
{
    struct nftnl_rule* rule = nftnl_rule_alloc();
    (void)data;

    if (rule == NULL) {
        return MNL_CB_ERROR;
    }
    if (nftnl_rule_nlmsg_parse(nlh, rule) < 0) {
        nftnl_rule_free(rule);
        return MNL_CB_ERROR;
    }

    printf("rule family=%s table=%s chain=%s",
        cfw_family_name(parse_family(nftnl_rule_get_u32(rule, NFTNL_RULE_FAMILY))),
        nftnl_rule_get_str(rule, NFTNL_RULE_TABLE),
        nftnl_rule_get_str(rule, NFTNL_RULE_CHAIN));
    if (nftnl_rule_is_set(rule, NFTNL_RULE_HANDLE)) {
        printf(" handle=%llu", (unsigned long long)nftnl_rule_get_u64(rule, NFTNL_RULE_HANDLE));
    }
    printf("\n");

    nftnl_rule_free(rule);
    return MNL_CB_OK;
}

int cfw_read_rules(cfw_family_t family, const char* table, const char* chain)
{
    char buffer[MNL_SOCKET_BUFFER_SIZE];
    uint32_t sequence = next_sequence();
    struct nlmsghdr* nlh;
    struct mnl_socket* socket;
    int ret;

    nlh = nftnl_rule_nlmsg_build_hdr(buffer, NFT_MSG_GETRULE, nft_family(family), NLM_F_DUMP | NLM_F_ACK, sequence);
    if (table != NULL || chain != NULL) {
        struct nftnl_rule* request = nftnl_rule_alloc();
        if (request == NULL) {
            return fail_msg("nftnl_rule_alloc failed");
        }
        nftnl_rule_set_u32(request, NFTNL_RULE_FAMILY, nft_family(family));
        if (table != NULL) {
            nftnl_rule_set_str(request, NFTNL_RULE_TABLE, table);
        }
        if (chain != NULL) {
            nftnl_rule_set_str(request, NFTNL_RULE_CHAIN, chain);
        }
        nftnl_rule_nlmsg_build_payload(nlh, request);
        nftnl_rule_free(request);
    }

    socket = mnl_socket_open(NETLINK_NETFILTER);
    if (socket == NULL) {
        return fail_errno("mnl_socket_open");
    }
    if (mnl_socket_bind(socket, 0, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(socket);
        return fail_errno("mnl_socket_bind");
    }
    if (mnl_socket_sendto(socket, nlh, nlh->nlmsg_len) < 0) {
        mnl_socket_close(socket);
        return fail_errno("mnl_socket_sendto");
    }

    do {
        ret = mnl_socket_recvfrom(socket, buffer, sizeof(buffer));
        if (ret < 0) {
            mnl_socket_close(socket);
            return fail_errno("mnl_socket_recvfrom");
        }

        ret = mnl_cb_run(buffer, (size_t)ret, sequence, mnl_socket_get_portid(socket), read_rule_callback, NULL);
        if (ret < 0) {
            mnl_socket_close(socket);
            return fail_errno("mnl_cb_run");
        }
    } while (ret > MNL_CB_STOP);

    mnl_socket_close(socket);
    return 0;
}

typedef struct monitor_context {
    cfw_rule_event_handler_t handler;
    void* user_data;
} monitor_context_t;

static int monitor_callback(const struct nlmsghdr* nlh, void* data)
{
    monitor_context_t* context = (monitor_context_t*)data;
    cfw_rule_event_t event;
    struct nftnl_rule* rule;
    uint16_t type = NFNL_MSG_TYPE(nlh->nlmsg_type);
    const char* table;
    const char* chain;

    if (type != NFT_MSG_NEWRULE && type != NFT_MSG_DELRULE) {
        return MNL_CB_OK;
    }

    rule = nftnl_rule_alloc();
    if (rule == NULL) {
        return MNL_CB_ERROR;
    }
    if (nftnl_rule_nlmsg_parse(nlh, rule) < 0) {
        nftnl_rule_free(rule);
        return MNL_CB_ERROR;
    }

    memset(&event, 0, sizeof(event));
    event.kind = type == NFT_MSG_NEWRULE ? CFW_CHANGE_CREATED : CFW_CHANGE_DELETED;
    event.family = parse_family(nftnl_rule_get_u32(rule, NFTNL_RULE_FAMILY));
    table = nftnl_rule_get_str(rule, NFTNL_RULE_TABLE);
    chain = nftnl_rule_get_str(rule, NFTNL_RULE_CHAIN);
    if (table != NULL) {
        snprintf(event.table, sizeof(event.table), "%s", table);
    }
    if (chain != NULL) {
        snprintf(event.chain, sizeof(event.chain), "%s", chain);
    }
    if (nftnl_rule_is_set(rule, NFTNL_RULE_HANDLE)) {
        event.handle = nftnl_rule_get_u64(rule, NFTNL_RULE_HANDLE);
        event.has_handle = 1;
    }

    context->handler(&event, context->user_data);
    nftnl_rule_free(rule);
    return MNL_CB_OK;
}

static void stop_monitor(int signum)
{
    (void)signum;
    g_monitor_running = 0;
}

int cfw_monitor_rules(cfw_rule_event_handler_t handler, void* user_data)
{
    struct mnl_socket* socket;
    monitor_context_t context;
    char buffer[MNL_SOCKET_BUFFER_SIZE];
    unsigned int groups = 1u << (NFNLGRP_NFTABLES - 1);
    struct timeval timeout;
    int ret;

    if (handler == NULL) {
        return fail_msg("monitor handler must be set");
    }

    socket = mnl_socket_open(NETLINK_NETFILTER);
    if (socket == NULL) {
        return fail_errno("mnl_socket_open");
    }
    if (mnl_socket_bind(socket, groups, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(socket);
        return fail_errno("mnl_socket_bind");
    }

    timeout.tv_sec = 0;
    timeout.tv_usec = 500000;
    if (setsockopt(mnl_socket_get_fd(socket), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
        mnl_socket_close(socket);
        return fail_errno("setsockopt");
    }

    context.handler = handler;
    context.user_data = user_data;
    g_monitor_running = 1;
    signal(SIGINT, stop_monitor);
    signal(SIGTERM, stop_monitor);

    while (g_monitor_running) {
        ret = mnl_socket_recvfrom(socket, buffer, sizeof(buffer));
        if (ret < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            mnl_socket_close(socket);
            return fail_errno("mnl_socket_recvfrom");
        }

        ret = mnl_cb_run(buffer, (size_t)ret, 0, 0, monitor_callback, &context);
        if (ret < 0) {
            mnl_socket_close(socket);
            return fail_errno("mnl_cb_run");
        }
    }

    mnl_socket_close(socket);
    return 0;
}
