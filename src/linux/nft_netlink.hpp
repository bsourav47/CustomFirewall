#pragma once

#include "custom_firewall/error.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <vector>

struct mnl_socket;
struct nlmsghdr;

namespace custom_firewall::linux_backend {

class NetlinkSocket {
public:
    NetlinkSocket();
    ~NetlinkSocket();

    NetlinkSocket(const NetlinkSocket&) = delete;
    NetlinkSocket& operator=(const NetlinkSocket&) = delete;

    [[nodiscard]] uint32_t port_id() const;
    void bind(unsigned int groups = 0);
    void set_receive_timeout(std::chrono::milliseconds timeout);
    void send(const void* data, size_t size);
    [[nodiscard]] std::vector<char> receive();

private:
    mnl_socket* socket_ = nullptr;
};

[[nodiscard]] uint32_t next_sequence();
void check_ack(NetlinkSocket& socket, uint32_t sequence);

} // namespace custom_firewall::linux_backend
