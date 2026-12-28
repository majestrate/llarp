#include <llarp/util/alloc.h>
#include <llarp/exit/context.hpp>
#include <memory>
#include <stdexcept>

namespace llarp::exit
{
  Context::Context(AbstractRouter* r) : m_Router(r)
  {}
  Context::~Context() = default;

  runtime::Task<void>
  Context::Tick(llarp_time_t now)
  {
    {
      std::vector<std::shared_ptr<handlers::ExitEndpoint>> exits;
      exits.reserve(m_Exits.size());
      for (const auto& [name, ep] : m_Exits)
        exits.push_back(ep);
      for (auto& ep : exits)
        co_await ep->Tick(now);
    }
    {
      auto itr = m_Closed.begin();
      while (itr != m_Closed.end())
      {
        if ((*itr)->ShouldRemove())
          itr = m_Closed.erase(itr);
        else
          ++itr;
      }
    }
  }

  void
  Context::Stop()
  {
    auto itr = m_Exits.begin();
    while (itr != m_Exits.end())
    {
      itr->second->Stop();
      m_Closed.emplace_back(std::move(itr->second));
      itr = m_Exits.erase(itr);
    }
  }

  void
  Context::CalculateExitTraffic(TrafficStats& stats)
  {
    auto itr = m_Exits.begin();
    while (itr != m_Exits.end())
    {
      itr->second->CalculateTrafficStats(stats);
      ++itr;
    }
  }

  exit::Endpoint*
  Context::FindEndpointForPath(const PathID_t& path) const
  {
    auto itr = m_Exits.begin();
    while (itr != m_Exits.end())
    {
      auto ep = itr->second->FindEndpointByPath(path);
      if (ep)
        return ep;
      ++itr;
    }
    return nullptr;
  }

  bool
  Context::ObtainNewExit(
      const PubKey& pk,
      const PathID_t& path,
      bool permitInternet,
      std::vector<exit::Policy> blacklist,
      std::vector<exit::Policy> whitelist)
  {
    auto itr = m_Exits.begin();
    while (itr != m_Exits.end())
    {
      if (itr->second->AllocateNewExit(pk, path, permitInternet, blacklist, whitelist))
        return true;
      ++itr;
    }
    return false;
  }

  std::shared_ptr<handlers::ExitEndpoint>
  Context::GetExitEndpoint(std::string name) const
  {
    if (auto itr = m_Exits.find(name); itr != m_Exits.end())
    {
      return itr->second;
    }
    return nullptr;
  }

  void
  Context::AddExitEndpoint(
      const std::string& name, const NetworkConfig& networkConfig, const DnsConfig& dnsConfig)
  {
    if (m_Exits.find(name) != m_Exits.end())
      throw std::invalid_argument{fmt::format("An exit with name {} already exists", name)};

    auto endpoint = std::make_unique<handlers::ExitEndpoint>(name, m_Router);
    endpoint->Configure(networkConfig, dnsConfig);

    // add endpoint
    if (!endpoint->Start())
      throw std::runtime_error{fmt::format("Failed to start endpoint {}", name)};

    m_Exits.emplace(name, std::move(endpoint));
  }

}  // namespace llarp::exit
