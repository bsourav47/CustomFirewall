#include "custom_firewall/rule.hpp"

#include "custom_firewall/error.hpp"

#include <cerrno>
#include <cstring>

namespace custom_firewall {

namespace {

template <typename T>
std::string unknown_value(T)
{
    return "unknown";
}

} // namespace

SystemError::SystemError(const std::string& operation, int error_code)
    : Error(operation + ": " + std::strerror(error_code))
    , code_(error_code)
{
}

std::string to_string(Family family)
{
    switch (family) {
    case Family::Inet:
        return "inet";
    case Family::IPv4:
        return "ip";
    case Family::IPv6:
        return "ip6";
    case Family::Bridge:
        return "bridge";
    case Family::Arp:
        return "arp";
    }
    return unknown_value(family);
}

std::string to_string(Hook hook)
{
    switch (hook) {
    case Hook::Prerouting:
        return "prerouting";
    case Hook::Input:
        return "input";
    case Hook::Forward:
        return "forward";
    case Hook::Output:
        return "output";
    case Hook::Postrouting:
        return "postrouting";
    }
    return unknown_value(hook);
}

std::string to_string(ChainType type)
{
    switch (type) {
    case ChainType::Filter:
        return "filter";
    case ChainType::Nat:
        return "nat";
    case ChainType::Route:
        return "route";
    }
    return unknown_value(type);
}

std::string to_string(Policy policy)
{
    switch (policy) {
    case Policy::Accept:
        return "accept";
    case Policy::Drop:
        return "drop";
    }
    return unknown_value(policy);
}

std::string to_string(Verdict verdict)
{
    switch (verdict) {
    case Verdict::Accept:
        return "accept";
    case Verdict::Drop:
        return "drop";
    case Verdict::Reject:
        return "reject";
    }
    return unknown_value(verdict);
}

std::string to_string(L4Protocol protocol)
{
    switch (protocol) {
    case L4Protocol::Tcp:
        return "tcp";
    case L4Protocol::Udp:
        return "udp";
    case L4Protocol::Icmp:
        return "icmp";
    case L4Protocol::Icmpv6:
        return "icmpv6";
    }
    return unknown_value(protocol);
}

} // namespace custom_firewall

