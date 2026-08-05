#include "custom_firewall/firewall.hpp"

#include "backend.hpp"

namespace custom_firewall {

FirewallClient::FirewallClient()
    : backend_(make_default_backend())
{
}

FirewallClient::FirewallClient(std::unique_ptr<FirewallBackend> backend)
    : backend_(std::move(backend))
{
}

FirewallClient::~FirewallClient() = default;

FirewallClient::FirewallClient(FirewallClient&&) noexcept = default;
FirewallClient& FirewallClient::operator=(FirewallClient&&) noexcept = default;

void FirewallClient::apply(const Ruleset& ruleset)
{
    backend_->apply(ruleset);
}

std::vector<Rule> FirewallClient::read(const RulesetSelector& selector)
{
    return backend_->read(selector);
}

void FirewallClient::watch(const WatchOptions& options, const ChangeHandler& handler)
{
    backend_->watch(options, handler);
}

void FirewallClient::stop_watch()
{
    backend_->stop_watch();
}

} // namespace custom_firewall

