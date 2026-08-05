#include "custom_firewall/error.hpp"
#include "custom_firewall/firewall.hpp"
#include "custom_firewall/ruleset_builder.hpp"

#include <exception>
#include <iostream>

int main()
{
    using namespace custom_firewall;

    try {
        auto ruleset = RulesetBuilder {}
            .table(Family::Inet, "cfw_test")
            .base_chain(
                Family::Inet,
                "cfw_test",
                "output",
                ChainType::Filter,
                Hook::Output,
                0,
                Policy::Accept)
            .rule(Family::Inet, "cfw_test", "output")
                .destination("1.1.1.1/32")
                .udp()
                .destination_port(53)
                .accept()
                .comment("custom_firewall example: allow cloudflare dns")
                .add()
            .rule(Family::Inet, "cfw_test", "output")
                .destination("8.8.8.8/32")
                .udp()
                .destination_port(53)
                .accept()
                .comment("custom_firewall example: allow google dns")
                .add()
            .build();

        FirewallClient firewall;
        firewall.apply(ruleset);

        std::cout << "Applied test ruleset: inet cfw_test\n";
        std::cout << "Verify with: sudo nft list table inet cfw_test\n";
        std::cout << "Remove with: sudo nft delete table inet cfw_test\n";
    } catch (const Error& error) {
        std::cerr << "custom_firewall error: " << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
