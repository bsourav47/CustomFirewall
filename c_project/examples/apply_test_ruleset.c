#include "cfw/firewall.h"

#include <stdio.h>

int main(void)
{
    cfw_cidr_t cloudflare = {"1.1.1.1", 32};
    cfw_cidr_t google = {"8.8.8.8", 32};
    cfw_port_range_t dns = {53, 53};
    cfw_rule_t rule;
    cfw_apply_options_t options = {0};

    options.ensure_table = 1;
    options.ensure_chain = 1;
    options.chain_hook = CFW_HOOK_OUTPUT;
    options.chain_priority = 0;
    options.chain_policy = CFW_POLICY_ACCEPT;

    rule = (cfw_rule_t){0};
    rule.family = CFW_FAMILY_IPV4;
    rule.table = "cfw_c_test";
    rule.chain = "output";
    rule.destination = &cloudflare;
    rule.protocol = CFW_L4_UDP;
    rule.has_protocol = 1;
    rule.destination_port = &dns;
    rule.verdict = CFW_VERDICT_ACCEPT;
    if (cfw_apply_rule(&rule, &options) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    options.ensure_table = 0;
    options.ensure_chain = 0;
    rule.destination = &google;
    if (cfw_apply_rule(&rule, &options) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    printf("Applied C test ruleset: ip cfw_c_test\n");
    printf("Verify: sudo nft list table ip cfw_c_test\n");
    printf("Remove: sudo nft delete table ip cfw_c_test\n");
    return 0;
}
