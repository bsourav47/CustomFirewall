# Custom Firewall

`custom_firewall` is a C++20 library facade for Linux nftables. The public API models tables, chains, rules, reads kernel state, applies rulesets, and subscribes to nftables change notifications.

The Linux backend uses `libnftnl` and `libmnl`, the low-level Netfilter userspace APIs for the kernel `nf_tables` subsystem. If you meant a different library by `libfnftl`, rename the backend dependency and keep the same public API boundary.

## Design

- `include/custom_firewall/rule.hpp`: portable firewall domain model.
- `include/custom_firewall/ruleset_builder.hpp`: fluent builder for constructing rulesets.
- `include/custom_firewall/firewall.hpp`: public client API for apply, read, and watch.
- `src/backend.hpp`: backend interface hidden from consumers.
- `src/linux/nft_backend.cpp`: Linux nftables backend using libnftnl/libmnl.
- `src/null_backend.cpp`: buildable fallback for non-Linux hosts.
- `docs/diagrams/class_diagram.puml`: PlantUML class diagram.
- `docs/diagrams/component_diagram.puml`: PlantUML component diagram.
- `docs/diagrams/sequence_diagram.puml`: PlantUML sequence diagram.

The intended flow is:

1. Build a `Ruleset` with tables, chains, and rules.
2. Call `FirewallClient::apply()` to send Netlink updates.
3. Call `FirewallClient::read()` to dump kernel rules.
4. Call `FirewallClient::watch()` to subscribe to nftables events.

## Builder Usage

```cpp
#include <custom_firewall/firewall.hpp>
#include <custom_firewall/ruleset_builder.hpp>

using namespace custom_firewall;

FirewallClient firewall;

auto ruleset = RulesetBuilder {}
    .table(Family::Inet, "cfw")
    .base_chain(Family::Inet, "cfw", "input", ChainType::Filter, Hook::Input, 0, Policy::Drop)
    .rule(Family::Inet, "cfw", "input")
        .source("10.0.0.0/8")
        .tcp()
        .destination_port(443)
        .accept()
        .comment("allow internal https")
        .add()
    .build();

firewall.apply(ruleset);
```

## Diagrams

- [Class diagram source](docs/diagrams/class_diagram.puml) / [PNG](docs/diagrams/class_diagram.png)
- [Component diagram source](docs/diagrams/component_diagram.puml) / [PNG](docs/diagrams/component_diagram.png)
- [Sequence diagram source](docs/diagrams/sequence_diagram.puml) / [PNG](docs/diagrams/sequence_diagram.png)

## Build On Linux

Install dependencies:

```sh
sudo apt-get install build-essential cmake pkg-config libmnl-dev libnftnl-dev
```

Build:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
ctest --test-dir build
```

Applying firewall rules requires the usual nftables privileges, normally `CAP_NET_ADMIN` or root.
The nftables backend is Linux-only because it includes kernel Netfilter headers and links to `libnftnl`/`libmnl`.

## Runtime Example

The example app creates a disposable `ip cfw_test` table with an `output` chain and two DNS allow rules.

```sh
sudo ./build/custom_firewall_apply_example
sudo nft list table ip cfw_test
sudo nft delete table ip cfw_test
```

Run it only on a host where changing nftables state is acceptable.

## iptables-nft Interop Example

Create the standard `ip filter INPUT` chain through `iptables-nft`, then append another rule to the same table and chain through this library:

```sh
sudo iptables -I INPUT 1 -p icmp -s 127.0.0.1 -j ACCEPT -m comment --comment "iptables-nft seed rule"
sudo nft list chain ip filter INPUT

sudo ./build/custom_firewall_add_filter_input_rule
sudo nft list chain ip filter INPUT
```

The app appends:

```nft
ip saddr 127.0.0.1 tcp dport 65535 accept
```

Clean up both rules with:

```sh
sudo iptables -D INPUT -p icmp -s 127.0.0.1 -j ACCEPT -m comment --comment "iptables-nft seed rule"
sudo nft delete rule ip filter INPUT handle <handle-from-nft-list-output>
```

## Monitor Example

Run the monitor in one terminal:

```sh
sudo ./build/custom_firewall_monitor_rules
```

In another terminal, add or delete rules with `iptables-nft`, `nft`, or the example apps:

```sh
sudo iptables -I INPUT 1 -p icmp -s 127.0.0.1 -j ACCEPT
sudo iptables -D INPUT -p icmp -s 127.0.0.1 -j ACCEPT
```

The monitor prints rule create/delete events with family, table, chain, and handle when the kernel includes it.

## Current Backend Scope

The backend implements the library boundary, table creation, chain creation, rule creation, rule dump parsing for table/chain/handle metadata, and nftables event subscription. Rule creation supports:

- IPv4 and IPv6 source/destination CIDR matches.
- TCP, UDP, ICMP, and ICMPv6 protocol matches.
- TCP and UDP source/destination port matches, including ranges.
- `accept` and `drop` verdicts.
- Rule comments through nftables userdata.

Unsupported combinations fail before the ruleset is sent to the kernel, so a bad rule does not partially apply tables and chains first.
