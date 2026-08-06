#include "cfw/firewall.h"

#include <stdio.h>

int main(void)
{
    cfw_cidr_t loopback = {"127.0.0.1", 32};
    cfw_port_range_t port = {65535, 65535};
    cfw_rule_t rule = {0};
    cfw_apply_options_t options = {0};

    options.ensure_table = 1;
    options.ensure_chain = 1;
    options.chain_hook = CFW_HOOK_INPUT;
    options.chain_priority = 0;
    options.chain_policy = CFW_POLICY_ACCEPT;

    rule.family = CFW_FAMILY_IPV4;
    rule.table = "filter";
    rule.chain = "INPUT";
    rule.source = &loopback;
    rule.protocol = CFW_L4_TCP;
    rule.has_protocol = 1;
    rule.destination_port = &port;
    rule.verdict = CFW_VERDICT_ACCEPT;

    if (cfw_apply_rule(&rule, &options) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    printf("Appended C rule to ip filter INPUT\n");
    printf("Verify: sudo nft list chain ip filter INPUT\n");
    return 0;
}
