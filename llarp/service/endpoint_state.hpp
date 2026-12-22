#pragma once

#include <llarp/router_id.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/pendingbuffer.hpp>
#include <llarp/service/router_lookup_job.hpp>
#include <llarp/service/session.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/util/decaying_hashtable.hpp>
#include <llarp/service/lns_tracker.hpp>

#include <memory>
#include <set>
#include <unordered_map>

namespace llarp
{
  struct NetworkConfig;
  namespace service
  {
    struct EndpointState
    {
      std::set<RouterID> m_SnodeBlacklist;

      AbstractRouter* m_Router;
      std::string m_Keyfile;
      std::string m_Name;
      std::string m_NetNS;
      bool m_ExitEnabled = false;

      PendingTraffic m_PendingTraffic;

      Sessions m_RemoteSessions;
      Sessions m_DeadSessions;

      std::set<ConvoTag> m_InboundConvos;

      SNodeSessions m_SNodeSessions;

      std::unordered_multimap<Address, ServiceLookupWaiter*> m_PendingServiceLookups;
      std::unordered_map<Address, llarp_time_t> m_LastServiceLookupTimes;

      std::unordered_map<RouterID, uint32_t> m_ServiceLookupFails;

      PendingRouters m_PendingRouters;

      llarp_time_t m_LastPublish = 0s;
      llarp_time_t m_LastPublishAttempt = 0s;
      /// our introset
      IntroSet m_IntroSet;
      /// pending remote service lookups by id
      PendingLookups m_PendingLookups;

      /// conversations
      ConvoMap m_Sessions;

      OutboundSessions_t m_OutboundSessions;

      util::DecayingHashTable<std::string, std::variant<Address, RouterID>, std::hash<std::string>>
          nameCache;

      LNSLookupTracker lnsTracker;

      bool
      Configure(const NetworkConfig& conf);
    };

  }  // namespace service
}  // namespace llarp
