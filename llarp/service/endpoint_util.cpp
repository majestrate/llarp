#include <llarp/util/alloc.h>
#include <llarp/service/endpoint_util.hpp>

#include <llarp/exit/session.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/service/lookup.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  runtime::Task<void>
  EndpointUtil::ExpireSNodeSessions(llarp_time_t now, SNodeSessions& sessions)
  {
    std::vector<exit::BaseSession_ptr> toTick;
    auto itr = sessions.begin();
    while (itr != sessions.end())
    {
      if (itr->second->ShouldRemove() && itr->second->IsStopped())
      {
        itr = sessions.erase(itr);
        continue;
      }
      // expunge next tick
      if (itr->second->IsExpired(now))
      {
        itr->second->Stop();
      }
      else
      {
        toTick.push_back(itr->second);
      }

      ++itr;
    }
    for (auto& session : toTick)
      co_await session->Tick(now);
  }

  void
  EndpointUtil::ExpirePendingTx(llarp_time_t now, PendingLookups& lookups)
  {
    std::vector<std::unique_ptr<IServiceLookup>> timedout;
    for (auto itr = lookups.begin(); itr != lookups.end();)
    {
      if (!itr->second->IsTimedOut(now))
      {
        ++itr;
        continue;
      }
      timedout.emplace_back(std::move(itr->second));
      itr = lookups.erase(itr);
    }

    for (const auto& lookup : timedout)
    {
      log::warning(logcat, "{} timed out txid={}", lookup->name, lookup->txid);
      lookup->HandleTimeout();
    }
  }

  void
  EndpointUtil::ExpirePendingRouterLookups(llarp_time_t now, PendingRouters& routers)
  {
    std::vector<RouterLookupJob> expired;
    for (auto itr = routers.begin(); itr != routers.end();)
    {
      if (!itr->second.IsExpired(now))
      {
        ++itr;
        continue;
      }
      log::warning(logcat, "lookup for {} timed out", itr->first);
      expired.push_back(std::move(itr->second));
      itr = routers.erase(itr);
    }
    for (auto& job : expired)
      job.InformResult({});
  }

  void
  EndpointUtil::DeregisterDeadSessions(llarp_time_t now, Sessions& sessions)
  {
    auto itr = sessions.begin();
    while (itr != sessions.end())
    {
      if (itr->second->IsDone(now))
      {
        itr = sessions.erase(itr);
      }
      else
      {
        ++itr;
      }
    }
  }

  runtime::Task<void>
  EndpointUtil::TickRemoteSessions(
      llarp_time_t now, Sessions& remoteSessions, Sessions& deadSessions, ConvoMap& sessions)
  {
    std::vector<std::shared_ptr<OutboundContext>> toTick;
    toTick.reserve(remoteSessions.size() + deadSessions.size());
    auto itr = remoteSessions.begin();
    while (itr != remoteSessions.end())
    {
      if (itr->second->Pump(now))
      {
        log::info(
            logcat,
            "marking session as dead T={} to {}",
            itr->second->currentConvoTag,
            itr->second->Addr().ToString());
        itr->second->Stop();
        sessions.erase(itr->second->currentConvoTag);
        deadSessions.emplace(std::move(*itr));
        itr = remoteSessions.erase(itr);
      }
      else
      {
        toTick.push_back(itr->second);
        ++itr;
      }
    }
    for (auto& item : deadSessions)
      toTick.push_back(item.second);
    for (auto& session : toTick)
      co_await session->Tick(now);
  }

  void
  EndpointUtil::ExpireConvoSessions(llarp_time_t now, ConvoMap& sessions)
  {
    auto itr = sessions.begin();
    while (itr != sessions.end())
    {
      if (itr->second.IsExpired(now))
      {
        log::info(logcat, "Expire session T={} to {}", itr->first, itr->second.Addr().ToString());
        itr = sessions.erase(itr);
      }
      else
        ++itr;
    }
  }

  void
  EndpointUtil::StopRemoteSessions(Sessions& remoteSessions)
  {
    for (auto& item : remoteSessions)
    {
      item.second->Stop();
    }
  }

  void
  EndpointUtil::StopSnodeSessions(SNodeSessions& sessions)
  {
    for (auto& item : sessions)
    {
      item.second->Stop();
    }
  }

  bool
  EndpointUtil::HasPathToService(const Address& addr, const Sessions& remoteSessions)
  {
    auto range = remoteSessions.equal_range(addr);
    auto itr = range.first;
    while (itr != range.second)
    {
      if (itr->second->ReadyToSend())
        return true;
      ++itr;
    }
    return false;
  }

  bool
  EndpointUtil::GetConvoTagsForService(
      const ConvoMap& sessions, const Address& info, std::set<ConvoTag>& tags)
  {
    bool inserted = false;
    auto itr = sessions.begin();
    while (itr != sessions.end())
    {
      if (itr->second.remote.Addr() == info)
      {
        if (tags.emplace(itr->first).second)
        {
          inserted = true;
        }
      }
      ++itr;
    }
    return inserted;
  }
}  // namespace llarp::service
