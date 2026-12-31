#pragma once

#include <llarp/net/ip.hpp>
#include <llarp/net/ip_range.hpp>
#include <llarp/router_id.hpp>
#include <llarp/service/address.hpp>
#include <llarp/util/aligned.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/time.hpp>

#include <functional>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <variant>

namespace llarp::handlers::tun
{
  /// Owns TUN virtual IP allocation, bidirectional IP<->address maps, SNode flags,
  /// activity tracking, and optional bencoded persistence.
  struct AddressMap
  {
    std::unordered_map<net::ipv6addr_t, AlignedBuffer<32>> ipToAddr;
    std::unordered_map<AlignedBuffer<32>, net::ipv6addr_t> addrToIP;
    std::unordered_map<AlignedBuffer<32>, bool> snodes;
    std::unordered_map<net::ipv6addr_t, llarp_time_t> ipActivity;
    net::ipv6addr_t ourIP{};
    net::ipv6addr_t ourIPv6{};
    huint128_t nextIP{};
    net::ipv6addr_t maxIP{};
    IPRange ourRange{};
    std::optional<net::ipv6addr_t> baseV6Address;
    std::optional<fs::path> persistFile;

    void
    InitAllocator();

    bool
    HasLocalIP(const net::ipv6addr_t& ip) const;

    bool
    HasAddress(const AlignedBuffer<32>& addr) const;

    bool
    HasRemoteForIP(const net::ipv6addr_t& ip) const;

    bool
    IsSNode(const AlignedBuffer<32>& addr) const;

    std::optional<std::variant<service::Address, RouterID>>
    ObtainAddrForIP(const net::ipv6addr_t& ip) const;

    net::ipv6addr_t
    ObtainIPForAddr(
        const std::variant<service::Address, RouterID>& addr,
        llarp_time_t now,
        std::string_view endpointName);

    bool
    MapAddress(
        const service::Address& addr,
        const net::ipv6addr_t& ip,
        bool isSNode,
        llarp_time_t now,
        std::string_view endpointName);

    void
    MarkIPActive(const net::ipv6addr_t& ip, llarp_time_t now, std::string_view endpointName);

    void
    MarkIPActiveForever(const net::ipv6addr_t& ip);

    void
    LoadFromDisk(llarp_time_t now, std::string_view endpointName);

    void
    SaveToDisk(
        std::string_view endpointName,
        const std::function<bool(const service::Address&)>& shouldPersist) const;
  };

}  // namespace llarp::handlers::tun
