#pragma once

#include "custom_firewall/firewall.hpp"

#include <memory>

namespace custom_firewall {

class FirewallBackend {
public:
    virtual ~FirewallBackend() = default;

    virtual void apply(const Ruleset& ruleset) = 0;
    [[nodiscard]] virtual std::vector<Rule> read(const RulesetSelector& selector) = 0;
    virtual void watch(const WatchOptions& options, const ChangeHandler& handler) = 0;
    virtual void stop_watch() = 0;
};

std::unique_ptr<FirewallBackend> make_default_backend();

} // namespace custom_firewall
