#include "nft_netlink.hpp"

#include <cerrno>
#include <ctime>

#include <libmnl/libmnl.h>
#include <linux/netlink.h>
#include <linux/netfilter.h>
#include <sys/socket.h>

namespace custom_firewall::linux_backend {

namespace {

size_t socket_buffer_size()
{
    return static_cast<size_t>(MNL_SOCKET_BUFFER_SIZE);
}

} // namespace

NetlinkSocket::NetlinkSocket()
{
    socket_ = mnl_socket_open(NETLINK_NETFILTER);
    if (socket_ == nullptr) {
        throw SystemError("mnl_socket_open(NETLINK_NETFILTER)", errno);
    }
}

NetlinkSocket::~NetlinkSocket()
{
    if (socket_ != nullptr) {
        mnl_socket_close(socket_);
    }
}

uint32_t NetlinkSocket::port_id() const
{
    return mnl_socket_get_portid(socket_);
}

void NetlinkSocket::bind(unsigned int groups)
{
    if (mnl_socket_bind(socket_, groups, MNL_SOCKET_AUTOPID) < 0) {
        throw SystemError("mnl_socket_bind", errno);
    }
}

void NetlinkSocket::set_receive_timeout(std::chrono::milliseconds timeout)
{
    timeval tv {};
    tv.tv_sec = static_cast<long>(timeout.count() / 1000);
    tv.tv_usec = static_cast<long>((timeout.count() % 1000) * 1000);

    if (setsockopt(mnl_socket_get_fd(socket_), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        throw SystemError("setsockopt(SO_RCVTIMEO)", errno);
    }
}

void NetlinkSocket::send(const void* data, size_t size)
{
    if (mnl_socket_sendto(socket_, data, size) < 0) {
        throw SystemError("mnl_socket_sendto", errno);
    }
}

std::vector<char> NetlinkSocket::receive()
{
    std::vector<char> buffer(socket_buffer_size());
    const int bytes = mnl_socket_recvfrom(socket_, buffer.data(), buffer.size());
    if (bytes < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return {};
        }
        throw SystemError("mnl_socket_recvfrom", errno);
    }
    buffer.resize(static_cast<size_t>(bytes));
    return buffer;
}

uint32_t next_sequence()
{
    static uint32_t sequence = static_cast<uint32_t>(std::time(nullptr));
    return ++sequence;
}

void check_ack(NetlinkSocket& socket, uint32_t sequence)
{
    const auto buffer = socket.receive();
    const int ret = mnl_cb_run(buffer.data(), buffer.size(), sequence, socket.port_id(), nullptr, nullptr);
    if (ret < 0) {
        throw SystemError("netlink ack", errno);
    }
}

} // namespace custom_firewall::linux_backend
