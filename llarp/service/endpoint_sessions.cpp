#include <llarp/service/endpoint_sessions.hpp>

#include <llarp/exit/session.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/service/endpoint_util.hpp>
#include <llarp/service/outbound_context.hpp>
#include <llarp/util/logging.hpp>

#include <utility>
#include <vector>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  bool
  SessionTable::HasConvoTag(const ConvoTag& tag) const
  {
    return sessions.find(tag) != sessions.end();
  }

  bool
  SessionTable::HasInboundConvo(const Address& addr) const
  {
    for (const auto& item : sessions)
    {
      if (item.second.remote.Addr() == addr and item.second.inbound)
        return true;
    }
    return false;
  }

  bool
  SessionTable::HasOutboundConvo(const Address& addr) const
  {
    for (const auto& item : sessions)
    {
      if (item.second.remote.Addr() == addr && not item.second.inbound)
        return true;
    }
    return false;
  }

  bool
  SessionTable::HasFlowToService(const Address& addr) const
  {
    return HasOutboundConvo(addr) or HasInboundConvo(addr);
  }

  bool
  SessionTable::BeginIntroAuth(const ConvoTag& tag)
  {
    if (tag.IsZero() or HasConvoTag(tag))
      return false;
    return inFlightIntroTags.insert(tag).second;
  }

  void
  SessionTable::EndIntroAuth(const ConvoTag& tag)
  {
    inFlightIntroTags.erase(tag);
  }

  bool
  SessionTable::InsertSessionIfAbsent(
      const ConvoTag& tag,
      const ServiceInfo& info,
      bool inbound,
      const Introduction& replyIntro,
      const SharedSecret& sharedKey,
      std::string_view endpointName)
  {
    if (tag.IsZero() or info.Addr().IsZero())
    {
      log::error(logcat, "{} cannot insert invalid session {} T={}", endpointName, info, tag);
      return false;
    }
    Session session{};
    session.remote = info;
    session.inbound = inbound;
    session.replyIntro = replyIntro;
    session.sharedKey = sharedKey;
    return sessions.try_emplace(tag, std::move(session)).second;
  }

  void
  SessionTable::NotifyVerifiedInboundTraffic(
      const ConvoTag& tag, const Address& remote, llarp_time_t now)
  {
    auto [first, last] = remoteSessions.equal_range(remote);
    for (auto itr = first; itr != last; ++itr)
    {
      if (itr->second and itr->second->currentConvoTag == tag)
      {
        itr->second->MarkInboundTrafficVerified(now);
        break;
      }
    }
  }

  void
  SessionTable::PutSenderFor(
      const ConvoTag& tag, const ServiceInfo& info, bool inbound, std::string_view endpointName)
  {
    if (info.Addr().IsZero())
    {
      log::error(logcat, "{} cannot put invalid service info {} T={}", endpointName, info, tag);
      return;
    }
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
    {
      itr = sessions.emplace(tag, Session{}).first;
      itr->second.inbound = inbound;
      itr->second.remote = info;
    }
  }

  bool
  SessionTable::GetSenderFor(const ConvoTag& tag, ServiceInfo& si) const
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return false;
    si = itr->second.remote;
    si.UpdateAddr();
    return true;
  }

  void
  SessionTable::PutIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    auto& s = sessions[tag];
    s.intro = intro;
  }

  bool
  SessionTable::GetIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return false;
    intro = itr->second.intro;
    return true;
  }

  void
  SessionTable::PutReplyIntroFor(const ConvoTag& tag, const Introduction& intro)
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return;
    itr->second.replyIntro = intro;
  }

  bool
  SessionTable::GetReplyIntroFor(const ConvoTag& tag, Introduction& intro) const
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return false;
    intro = itr->second.replyIntro;
    return true;
  }

  bool
  SessionTable::GetConvoTagsForService(const Address& addr, std::set<ConvoTag>& tags) const
  {
    return EndpointUtil::GetConvoTagsForService(sessions, addr, tags);
  }

  bool
  SessionTable::GetCachedSessionKeyFor(const ConvoTag& tag, SharedSecret& secret) const
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return false;
    secret = itr->second.sharedKey;
    return true;
  }

  void
  SessionTable::PutCachedSessionKeyFor(const ConvoTag& tag, const SharedSecret& secret)
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      itr = sessions.emplace(tag, Session{}).first;
    itr->second.sharedKey = secret;
  }

  void
  SessionTable::ConvoTagTX(const ConvoTag& tag)
  {
    if (auto itr = sessions.find(tag); itr != sessions.end())
      itr->second.TX();
  }

  void
  SessionTable::ConvoTagRX(const ConvoTag& tag)
  {
    if (auto itr = sessions.find(tag); itr != sessions.end())
      itr->second.RX();
  }

  std::optional<uint64_t>
  SessionTable::GetSeqNoForConvo(const ConvoTag& tag)
  {
    auto itr = sessions.find(tag);
    if (itr == sessions.end())
      return std::nullopt;
    return itr->second.seqno++;
  }

  void
  SessionTable::RemoveConvoTag(const ConvoTag& tag)
  {
    sessions.erase(tag);
  }

  void
  SessionTable::MarkAddressOutbound(const std::variant<Address, RouterID>& addr)
  {
    if (const auto* ptr = std::get_if<Address>(&addr))
      outboundSessions.insert(*ptr);
  }

  bool
  SessionTable::WantsOutboundSession(const Address& addr) const
  {
    return outboundSessions.count(addr) > 0;
  }

  size_t
  SessionTable::UniqueEndpoints() const noexcept
  {
    return remoteSessions.size() + snodeSessions.size();
  }

  std::optional<std::variant<Address, RouterID>>
  SessionTable::GetEndpointWithConvoTag(const ConvoTag& tag) const
  {
    auto itr = sessions.find(tag);
    if (itr != sessions.end())
      return itr->second.remote.Addr();

    for (const auto& item : snodeSessions)
    {
      if (const auto maybe = item.second->CurrentPath())
      {
        if (ConvoTag{maybe->as_array()} == tag)
          return item.first;
      }
    }
    return std::nullopt;
  }

  std::optional<ConvoTag>
  SessionTable::GetBestConvoTagFor(
      const std::variant<Address, RouterID>& remote,
      const Address& localAddr,
      const PathByRouterFn& getPathByRouter) const
  {
    // Get convotag with lowest estimated RTT.
    if (const auto* ptr = std::get_if<Address>(&remote))
    {
      llarp_time_t rtt = 30s;
      std::optional<ConvoTag> ret = std::nullopt;
      for (const auto& [tag, session] : sessions)
      {
        if (tag.IsZero())
          continue;
        if (session.remote.Addr() != *ptr)
          continue;
        if (*ptr == localAddr)
          return tag;
        if (session.inbound)
        {
          auto path = getPathByRouter(session.replyIntro.router);
          // If we have no path to the remote router that's fine; still use it just in case this
          // is the only one we have.
          if (path == nullptr)
          {
            if (not ret)
              ret = tag;
            continue;
          }
          if (path->IsReady())
          {
            const auto rttEstimate = (session.replyIntro.latency + path->intro.latency) * 2;
            if (rttEstimate < rtt)
            {
              ret = tag;
              rtt = rttEstimate;
            }
          }
        }
        else
        {
          auto range = remoteSessions.equal_range(*ptr);
          bool foundReady = false;
          for (auto itr = range.first; itr != range.second; ++itr)
          {
            const auto estRTT = itr->second->RTT();
            if (itr->second->ReadyToSend() and estRTT > 0s)
            {
              foundReady = true;
              if (estRTT < rtt)
              {
                ret = tag;
                rtt = estRTT;
              }
            }
          }
          // Incoming handshake on a mapped outbound peer is stored as
          // inbound=false with no OutboundContext; still a usable convo.
          if (not foundReady and not ret)
            ret = tag;
        }
      }
      return ret;
    }
    if (const auto* ptr = std::get_if<RouterID>(&remote))
    {
      auto itr = snodeSessions.find(*ptr);
      if (itr == snodeSessions.end())
        return std::nullopt;
      if (auto maybe = itr->second->CurrentPath())
        return ConvoTag{maybe->as_array()};
    }
    return std::nullopt;
  }

  std::optional<ConvoTag>
  SessionTable::GetBestInboundConvoTagFor(
      const Address& remote, const Address& localAddr, const PathByRouterFn& getPathByRouter) const
  {
    llarp_time_t rtt = 30s;
    std::optional<ConvoTag> ret = std::nullopt;
    for (const auto& [tag, session] : sessions)
    {
      if (tag.IsZero() or not session.inbound or session.remote.Addr() != remote)
        continue;
      if (remote == localAddr)
        return tag;
      auto path = getPathByRouter(session.replyIntro.router);
      if (path == nullptr)
      {
        if (not ret)
          ret = tag;
        continue;
      }
      if (path->IsReady())
      {
        const auto rttEstimate = (session.replyIntro.latency + path->intro.latency) * 2;
        if (rttEstimate < rtt)
        {
          ret = tag;
          rtt = rttEstimate;
        }
      }
    }
    return ret;
  }

  void
  SessionTable::ResetInternalState()
  {
    static auto resetState = [](auto& container, auto getter) {
      for (auto& item : container)
        getter(item)->ResetInternalState();
    };
    resetState(remoteSessions, [](const auto& item) { return &item.second->Paths(); });
    resetState(snodeSessions, [](const auto& item) { return item.second; });
  }

  runtime::Task<bool>
  SessionTable::PumpSessions(
      llarp_time_t now, runtime::Actor& actor, const RemoveConvoTagFn& onRemoveConvoTag)
  {
    std::vector<std::shared_ptr<OutboundContext>> toFlush;
    for (auto itr = remoteSessions.begin(); itr != remoteSessions.end();)
    {
      if (itr->second->Pump(now))
      {
        itr->second->Stop();
        onRemoveConvoTag(itr->second->currentConvoTag);
        deadSessions.emplace(itr->first, itr->second);
        itr = remoteSessions.erase(itr);
      }
      else
      {
        toFlush.push_back(itr->second);
        ++itr;
      }
    }
    for (auto& ctx : toFlush)
    {
      co_await ctx->FlushUpstreamAsync();
      try
      {
        if (not co_await actor.invoke([] { return true; }))
          co_return false;
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return false;
      }
    }
    try
    {
      // send downstream packets to user for snode, writes on TUN.
      for (const auto& [router, session] : snodeSessions)
        session->FlushDownstream();
      // send upstream traffic to snode from what is currently queued.
      for (const auto& [router, session] : snodeSessions)
        session->FlushUpstream();
    }
    catch (std::exception& e)
    {
      log::warning(logcat, "Pump() Flush: {}", e.what());
    }
    co_return true;
  }

}  // namespace llarp::service
