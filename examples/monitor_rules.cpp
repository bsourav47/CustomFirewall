#include "custom_firewall/error.hpp"
#include "custom_firewall/firewall.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <exception>
#include <iostream>
#include <thread>

namespace {

std::atomic_bool running{true};

void handle_signal(int)
{
    running.store(false);
}

const char* change_kind(custom_firewall::ChangeKind kind)
{
    using custom_firewall::ChangeKind;

    switch (kind) {
    case ChangeKind::Created:
        return "created";
    case ChangeKind::Updated:
        return "updated";
    case ChangeKind::Deleted:
        return "deleted";
    case ChangeKind::Unknown:
        return "unknown";
    }

    return "unknown";
}

} // namespace

int main()
{
    using namespace custom_firewall;

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    try {
        FirewallClient firewall;
        WatchOptions options;
        options.family = Family::IPv4;

        firewall.watch(options, [](const RuleChange& change) {
            const auto& rule = change.rule;

            std::cout << change_kind(change.kind)
                      << " rule"
                      << " family=" << to_string(rule.family)
                      << " table=" << rule.table
                      << " chain=" << rule.chain;

            if (rule.handle) {
                std::cout << " handle=" << *rule.handle;
            }

            std::cout << '\n';
        });

        std::cout << "Monitoring nftables rule changes. Press Ctrl+C to stop.\n";

        while (running.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        firewall.stop_watch();
    } catch (const Error& error) {
        std::cerr << "custom_firewall error: " << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}
