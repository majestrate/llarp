#pragma once
#include <llarp/exit/policy.hpp>
#include <llarp/handlers/exit.hpp>

#include <string>
#include <unordered_map>

namespace llarp::exit
{
  /// owner of all the exit endpoints
  struct Context
  {
    Context(AbstractRouter* r);
    ~Context();

    runtime::Task<void>
    Tick(llarp_time_t now);

    /// send close to all exit sessions and remove all sessions
    void
    Stop();

    void
    AddExitEndpoint(
        const std::string& name, const NetworkConfig& networkConfig, const DnsConfig& dnsConfig);

    bool
    ObtainNewExit(
        const PubKey& remote,
        const PathID_t& path,
        bool permitInternet,
        std::vector<exit::Policy> blacklist = {},
        std::vector<exit::Policy> whitelist = {});

    exit::Endpoint*
    FindEndpointForPath(const PathID_t& path) const;

    /// calculate (pk, tx, rx) for all exit traffic
    using TrafficStats = std::unordered_map<PubKey, std::pair<uint64_t, uint64_t>>;

    void
    CalculateExitTraffic(TrafficStats& stats);

    std::shared_ptr<handlers::ExitEndpoint>
    GetExitEndpoint(std::string name) const;

   private:
    AbstractRouter* m_Router;
    std::unordered_map<std::string, std::shared_ptr<handlers::ExitEndpoint>> m_Exits;
    std::list<std::shared_ptr<handlers::ExitEndpoint>> m_Closed;
  };
}  // namespace llarp::exit
