#pragma once

#include "custom_firewall/rule.hpp"

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace custom_firewall {

enum class ChangeKind {
    Created,
    Updated,
    Deleted,
    Unknown,
};

struct RuleChange {
    ChangeKind kind = ChangeKind::Unknown;
    Rule rule;
};

using ChangeHandler = std::function<void(const RuleChange&)>;

struct WatchOptions {
    std::optional<Family> family;
    std::chrono::milliseconds poll_timeout{500};
};

class FirewallBackend;

class FirewallClient {
public:
    FirewallClient();
    explicit FirewallClient(std::unique_ptr<FirewallBackend> backend);
    ~FirewallClient();

    FirewallClient(const FirewallClient&) = delete;
    FirewallClient& operator=(const FirewallClient&) = delete;
    FirewallClient(FirewallClient&&) noexcept;
    FirewallClient& operator=(FirewallClient&&) noexcept;

    void apply(const Ruleset& ruleset);
    [[nodiscard]] std::vector<Rule> read(const RulesetSelector& selector = {});

    void watch(const WatchOptions& options, const ChangeHandler& handler);
    void stop_watch();

private:
    std::unique_ptr<FirewallBackend> backend_;
};

} // namespace custom_firewall

