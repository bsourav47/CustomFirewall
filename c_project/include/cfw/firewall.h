#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum cfw_family {
    CFW_FAMILY_INET,
    CFW_FAMILY_IPV4,
    CFW_FAMILY_IPV6,
} cfw_family_t;

typedef enum cfw_hook {
    CFW_HOOK_PREROUTING,
    CFW_HOOK_INPUT,
    CFW_HOOK_FORWARD,
    CFW_HOOK_OUTPUT,
    CFW_HOOK_POSTROUTING,
} cfw_hook_t;

typedef enum cfw_policy {
    CFW_POLICY_ACCEPT,
    CFW_POLICY_DROP,
} cfw_policy_t;

typedef enum cfw_verdict {
    CFW_VERDICT_ACCEPT,
    CFW_VERDICT_DROP,
} cfw_verdict_t;

typedef enum cfw_l4_protocol {
    CFW_L4_TCP,
    CFW_L4_UDP,
    CFW_L4_ICMP,
    CFW_L4_ICMPV6,
} cfw_l4_protocol_t;

typedef enum cfw_change_kind {
    CFW_CHANGE_CREATED,
    CFW_CHANGE_DELETED,
} cfw_change_kind_t;

typedef struct cfw_cidr {
    const char* address;
    uint8_t prefix;
} cfw_cidr_t;

typedef struct cfw_port_range {
    uint16_t first;
    uint16_t last;
} cfw_port_range_t;

typedef struct cfw_rule {
    cfw_family_t family;
    const char* table;
    const char* chain;
    const cfw_cidr_t* source;
    const cfw_cidr_t* destination;
    cfw_l4_protocol_t protocol;
    int has_protocol;
    const cfw_port_range_t* source_port;
    const cfw_port_range_t* destination_port;
    cfw_verdict_t verdict;
    const char* comment;
} cfw_rule_t;

typedef struct cfw_apply_options {
    int ensure_table;
    int ensure_chain;
    cfw_hook_t chain_hook;
    int chain_priority;
    cfw_policy_t chain_policy;
} cfw_apply_options_t;

typedef struct cfw_rule_event {
    cfw_change_kind_t kind;
    cfw_family_t family;
    char table[64];
    char chain[64];
    uint64_t handle;
    int has_handle;
} cfw_rule_event_t;

typedef void (*cfw_rule_event_handler_t)(const cfw_rule_event_t* event, void* user_data);

const char* cfw_last_error(void);
const char* cfw_family_name(cfw_family_t family);
const char* cfw_change_kind_name(cfw_change_kind_t kind);

int cfw_create_table(cfw_family_t family, const char* table);
int cfw_create_base_chain(
    cfw_family_t family,
    const char* table,
    const char* chain,
    cfw_hook_t hook,
    int priority,
    cfw_policy_t policy);
int cfw_add_rule(const cfw_rule_t* rule);
int cfw_apply_rule(const cfw_rule_t* rule, const cfw_apply_options_t* options);
int cfw_read_rules(cfw_family_t family, const char* table, const char* chain);
int cfw_monitor_rules(cfw_rule_event_handler_t handler, void* user_data);

#ifdef __cplusplus
}
#endif
