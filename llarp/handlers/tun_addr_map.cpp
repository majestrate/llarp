#include <llarp/handlers/tun_addr_map.hpp>

#include <llarp/constants/platform.hpp>
#include <llarp/encoding/bt.hpp>
#include <llarp/endpoint_base.hpp>
#include <llarp/service/name.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/str.hpp>

#include <algorithm>
#include <chrono>
#include <map>
#include <string>
#include <vector>

namespace llarp::handlers
{
  static auto logcat = log::Cat("tun");

  void
  TunAddressMap::InitAllocator()
  {
    nextIP = net::ToHost(ourIP);
    maxIP = ourRange.HighestAddr();
  }

  bool
  TunAddressMap::HasLocalIP(const net::ipv6addr_t& ip) const
  {
    return ipToAddr.find(ip) != ipToAddr.end();
  }

  bool
  TunAddressMap::HasAddress(const AlignedBuffer<32>& addr) const
  {
    return addrToIP.find(addr) != addrToIP.end();
  }

  bool
  TunAddressMap::HasRemoteForIP(const net::ipv6addr_t& ip) const
  {
    return ipToAddr.find(ip) != ipToAddr.end();
  }

  bool
  TunAddressMap::IsSNode(const AlignedBuffer<32>& addr) const
  {
    auto itr = snodes.find(addr);
    return itr != snodes.end() and itr->second;
  }

  std::optional<std::variant<service::Address, RouterID>>
  TunAddressMap::ObtainAddrForIP(const net::ipv6addr_t& ip) const
  {
    auto itr = ipToAddr.find(ip);
    if (itr == ipToAddr.end())
      return std::nullopt;
    if (snodes.at(itr->second))
      return RouterID{itr->second};
    return service::Address{itr->second};
  }

  net::ipv6addr_t
  TunAddressMap::ObtainIPForAddr(
      const std::variant<service::Address, RouterID>& addr,
      llarp_time_t now,
      std::string_view endpointName)
  {
    net::ipv6addr_t allocated{0};
    AlignedBuffer<32> ident{};
    const bool snode = std::holds_alternative<RouterID>(addr);
    var::visit([&ident](auto&& val) { std::ranges::copy(val, ident.data()); }, addr);

    if (auto itr = addrToIP.find(ident); itr != addrToIP.end())
    {
      MarkIPActive(itr->second, now, endpointName);
      return itr->second;
    }

    if (nextIP < net::ToHost(maxIP))
    {
      do
      {
        allocated = net::ToNet(++nextIP);
      } while (ipToAddr.find(allocated) != ipToAddr.end() and nextIP < net::ToHost(maxIP));
      if (net::ToHost(allocated) < net::ToHost(maxIP))
      {
        addrToIP[ident] = allocated;
        ipToAddr[allocated] = ident;
        snodes[ident] = snode;
        var::visit(
            [&](auto&& remote) {
              log::info(logcat, "{} mapped {} to {}", endpointName, remote, allocated);
            },
            addr);
        MarkIPActive(allocated, now, endpointName);
        return allocated;
      }
    }

    // Pool full: evict least recently active IP.
    bool found = false;
    net::ipv6addr_t oldestIP{};
    llarp_time_t oldestAge = 0s;
    for (const auto& [ip, lastActive] : ipActivity)
    {
      if (lastActive <= now)
      {
        const auto age = now - lastActive;
        if (not found or age > oldestAge)
        {
          found = true;
          oldestIP = ip;
          oldestAge = age;
        }
      }
    }
    if (not found)
    {
      log::warning(logcat, "{} IP pool exhausted with no evictable entries", endpointName);
      return net::ipv6addr_t{};
    }

    if (auto oldItr = ipToAddr.find(oldestIP); oldItr != ipToAddr.end())
    {
      addrToIP.erase(oldItr->second);
      snodes.erase(oldItr->second);
    }
    ipToAddr[oldestIP] = ident;
    addrToIP[ident] = oldestIP;
    snodes[ident] = snode;
    ipActivity[oldestIP] = std::max(ipActivity[oldestIP], now);
    return oldestIP;
  }

  bool
  TunAddressMap::MapAddress(
      const service::Address& addr,
      const net::ipv6addr_t& ip,
      bool isSNode,
      llarp_time_t now,
      std::string_view endpointName)
  {
    auto itr = ipToAddr.find(ip);
    if (itr != ipToAddr.end())
    {
      log::warning(logcat, "{} already mapped to {}", ip, service::Address(itr->second).ToString());
      return false;
    }
    log::info(logcat, "{} map {} to {}", endpointName, addr.ToString(), ip);

    ipToAddr[ip] = addr.as_array();
    addrToIP[addr.as_array()] = ip;
    snodes[addr.as_array()] = isSNode;
    MarkIPActiveForever(ip);
    (void)now;
    return true;
  }

  void
  TunAddressMap::MarkIPActive(
      const net::ipv6addr_t& ip, llarp_time_t now, std::string_view endpointName)
  {
    log::debug(logcat, "{} address {} is active", endpointName, ip);
    ipActivity[ip] = std::max(now, ipActivity[ip]);
  }

  void
  TunAddressMap::MarkIPActiveForever(const net::ipv6addr_t& ip)
  {
    ipActivity[ip] = llarp_time_t::max();
  }

  void
  TunAddressMap::LoadFromDisk(llarp_time_t now, std::string_view endpointName)
  {
    if (not persistFile)
      return;
    const auto& file = *persistFile;
    if (not fs::exists(file))
    {
      log::info(
          logcat,
          "{} skipping loading addr map at {} as it does not currently exist",
          endpointName,
          file);
      return;
    }

    bool shouldLoadFile = true;
    {
      constexpr auto LastModifiedWindow = 1min;
      const auto lastmodified = fs::last_write_time(file);
      const auto fsNow = decltype(lastmodified)::clock::now();
      if (fsNow < lastmodified or fsNow - lastmodified > LastModifiedWindow)
        shouldLoadFile = false;
    }

    std::vector<char> data;
    if (auto maybe = util::OpenFileStream<fs::ifstream>(file, std::ios_base::binary);
        maybe and shouldLoadFile)
    {
      log::info(logcat, "{} loading address map file from {}", endpointName, file);
      maybe->seekg(0, std::ios_base::end);
      const auto len = static_cast<size_t>(maybe->tellg());
      maybe->seekg(0, std::ios_base::beg);
      data.resize(len);
      log::info(logcat, "{} reading {} bytes", endpointName, len);
      maybe->read(data.data(), static_cast<std::streamsize>(data.size()));
    }
    else if (shouldLoadFile)
    {
      log::info(
          logcat, "{} address map file {} does not exist, so we won't load it", endpointName, file);
    }
    else
    {
      log::info(logcat, "{} address map file {} not loaded because it's stale", endpointName, file);
    }

    if (data.empty())
      return;

    std::string_view bdata{data.data(), data.size()};
    log::debug(logcat, "{} parsing address map data: {}", endpointName, bdata);
    const auto parsed = llarp::bt_deserialize<llarp::bt_dict>(llarp::to_const_span(bdata));
    for (const auto& [key, value] : parsed)
    {
      net::ipv6addr_t ip{};
      if (not ip.FromString(key))
      {
        log::warning(logcat, "{} malformed IP in addr map data: {}", endpointName, key);
        continue;
      }
      if (ourIP == ip)
        continue;
      if (not ourRange.Contains(ip))
      {
        log::warning(logcat, "{} out of range IP in addr map data: {}", endpointName, ip);
        continue;
      }
      EndpointBase::AddressVariant_t addr;
      if (const auto* str = std::get_if<std::string>(&value))
      {
        if (auto maybe = service::ParseAddress(*str))
          addr = *maybe;
        else
        {
          log::warning(logcat, "{} invalid address in addr map: {}", endpointName, *str);
          continue;
        }
      }
      else
      {
        log::warning(logcat, "{} invalid first entry in addr map, not a string", endpointName);
        continue;
      }

      if (const auto* loki = std::get_if<service::Address>(&addr))
      {
        ipToAddr.emplace(ip, loki->as_array());
        addrToIP.emplace(loki->as_array(), ip);
        snodes[loki->as_array()] = false;
        log::info(logcat, "{} remapped {} to {}", endpointName, ip, *loki);
      }
      if (const auto* snode = std::get_if<RouterID>(&addr))
      {
        ipToAddr.emplace(ip, snode->as_array());
        addrToIP.emplace(snode->as_array(), ip);
        snodes[snode->as_array()] = true;
        log::info(logcat, "{} remapped {} to {}", endpointName, ip, *snode);
      }
      if (nextIP < net::ToHost(ip))
        nextIP = net::ToHost(ip);
      MarkIPActive(ip, now, endpointName);
    }
  }

  void
  TunAddressMap::SaveToDisk(
      std::string_view endpointName,
      const std::function<bool(const service::Address&)>& shouldPersist) const
  {
    if (not persistFile or platform::is_android)
      return;
    const auto& file = *persistFile;
    log::info(logcat, "{} saving address map to {}", endpointName, file);
    if (auto maybe = util::OpenFileStream<fs::ofstream>(file, std::ios_base::binary))
    {
      std::map<std::string, std::string> addrmap;
      for (const auto& [ip, addr] : ipToAddr)
      {
        if (not snodes.at(addr))
        {
          const service::Address a{addr};
          if (shouldPersist(a))
            addrmap[ip.ToString()] = a.ToString();
        }
      }
      const auto data = llarp::bt_serialize(addrmap);
      maybe->write(data.data(), static_cast<std::streamsize>(data.size()));
    }
  }

}  // namespace llarp::handlers
