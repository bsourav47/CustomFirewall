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
            .rule(Family::IPv4, "filter", "INPUT")
                .source("127.0.0.1/32")
                .tcp()
                .destination_port(65535)
                .accept()
                .add()
            .build();

        FirewallClient firewall;
        firewall.apply(ruleset);

        std::cout << "Appended rule to ip filter INPUT\n";
        std::cout << "Verify with: sudo nft list chain ip filter INPUT\n";
    } catch (const Error& error) {
        std::cerr << "custom_firewall error: " << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
