#include "backend.hpp"

#include "custom_firewall/error.hpp"

namespace custom_firewall {

class NullBackend final : public FirewallBackend {
public:
    void apply(const Ruleset&) override
    {
        throw UnsupportedError("custom_firewall was built without the Linux libnftnl backend");
    }

    std::vector<Rule> read(const RulesetSelector&) override
    {
        throw UnsupportedError("custom_firewall was built without the Linux libnftnl backend");
    }

    void watch(const WatchOptions&, const ChangeHandler&) override
    {
        throw UnsupportedError("custom_firewall was built without the Linux libnftnl backend");
    }

    void stop_watch() override {}
};

std::unique_ptr<FirewallBackend> make_default_backend()
{
    return std::make_unique<NullBackend>();
}

} // namespace custom_firewall

