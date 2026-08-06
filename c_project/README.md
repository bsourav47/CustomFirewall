# Custom Firewall C Project

This folder is a plain-C implementation of the same nftables activities as the C++ project. It uses `libnftnl` and `libmnl` directly.

## Build

```sh
cd ~/projects/CustomFirewall/c_project
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
```

## Apply Disposable Ruleset

The apply helper can create the missing table and base chain before adding rules.

```sh
sudo ./build/cfw_c_apply_test
sudo nft list table ip cfw_c_test
sudo nft delete table ip cfw_c_test
```

## Add Rule To iptables-nft Filter INPUT

The app can append to the standard `ip filter INPUT` chain. If the table or chain is missing, it creates them before adding the rule.

Optional seed rule:

```sh
sudo iptables -I INPUT 1 -p icmp -s 127.0.0.1 -j ACCEPT -m comment --comment "iptables-nft seed rule"
```

Append a rule with the C app:

```sh
sudo ./build/cfw_c_add_filter_input_rule
sudo nft list chain ip filter INPUT
```

## Monitor

Run in one terminal:

```sh
sudo ./build/cfw_c_monitor
```

Trigger events in another terminal:

```sh
sudo iptables -I INPUT 1 -p icmp -s 127.0.0.1 -j ACCEPT
sudo iptables -D INPUT -p icmp -s 127.0.0.1 -j ACCEPT
```
