#include "cfw/firewall.h"

#include <stdio.h>

static void print_event(const cfw_rule_event_t* event, void* user_data)
{
    (void)user_data;

    printf("%s rule family=%s table=%s chain=%s",
        cfw_change_kind_name(event->kind),
        cfw_family_name(event->family),
        event->table,
        event->chain);

    if (event->has_handle) {
        printf(" handle=%llu", (unsigned long long)event->handle);
    }

    printf("\n");
    fflush(stdout);
}

int main(void)
{
    printf("Monitoring nftables rule changes. Press Ctrl+C to stop.\n");
    if (cfw_monitor_rules(print_event, NULL) < 0) {
        fprintf(stderr, "%s\n", cfw_last_error());
        return 1;
    }

    return 0;
}

