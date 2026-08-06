#include "cfw/firewall.h"

#include <stdio.h>

int main(void)
{
    cfw_cidr_t cloudflare = {"1.1.1.1", 32};
    cfw_cidr_t google = {"8.8.8.8", 32};
    cfw_port_range_t dns = {53, 53};
    cfw_rule_t rule;

    if (cfw_create_table(CFW_FAMILY_IPV4, "cfw_c_test") < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }
    if (cfw_create_base_chain(CFW_FAMILY_IPV4, "cfw_c_test", "output", CFW_HOOK_OUTPUT, 0, CFW_POLICY_ACCEPT) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    rule = (cfw_rule_t){0};
    rule.family = CFW_FAMILY_IPV4;
    rule.table = "cfw_c_test";
    rule.chain = "output";
    rule.destination = &cloudflare;
    rule.protocol = CFW_L4_UDP;
    rule.has_protocol = 1;
    rule.destination_port = &dns;
    rule.verdict = CFW_VERDICT_ACCEPT;
    if (cfw_add_rule(&rule) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    rule.destination = &google;
    if (cfw_add_rule(&rule) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    printf("Applied C test ruleset: ip cfw_c_test\n");
    printf("Verify: sudo nft list table ip cfw_c_test\n");
    printf("Remove: sudo nft delete table ip cfw_c_test\n");
    return 0;
}

