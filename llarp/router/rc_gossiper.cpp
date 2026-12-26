#include <llarp/util/alloc.h>
#include <llarp/router/rc_gossiper.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/time.hpp>
#include <llarp/constants/link_layer.hpp>

namespace llarp
{
  // 30 minutes
  static constexpr auto RCGossipFilterDecayInterval = 30min;
  // (30 minutes * 2) - 5 minutes
  static constexpr auto GossipOurRCInterval = (RCGossipFilterDecayInterval * 2) - (5min);

  RCGossiper::RCGossiper()
      : I_RCGossiper(), m_Filter(std::chrono::duration_cast<Time_t>(RCGossipFilterDecayInterval))
  {}

  void
  RCGossiper::Init(ILinkManager* l, const RouterID& ourID, AbstractRouter* router)
  {
    m_OurRouterID = ourID;
    m_LinkManager = l;
    m_router = router;
  }

  bool
  RCGossiper::ShouldGossipOurRC(Time_t now) const
  {
    return now >= (m_LastGossipedOurRC + GossipOurRCInterval);
  }

  bool
  RCGossiper::IsOurRC(const RouterContact& rc) const
  {
    return rc.pubkey == m_OurRouterID;
  }

  void
  RCGossiper::Decay(Time_t now)
  {
    m_Filter.Decay(now);
  }

  void
  RCGossiper::Forget(const RouterID& pk)
  {
    m_Filter.Remove(pk);
    if (m_OurRouterID == pk)
      m_LastGossipedOurRC = 0s;
  }

  TimePoint_t
  RCGossiper::NextGossipAt() const
  {
    if (auto maybe = LastGossipAt())
      return *maybe + GossipOurRCInterval;
    return DateClock_t::now();
  }

  std::optional<TimePoint_t>
  RCGossiper::LastGossipAt() const
  {
    if (m_LastGossipedOurRC == 0s)
      return std::nullopt;
    return DateClock_t::time_point{m_LastGossipedOurRC};
  }

  runtime::Task<void>
  RCGossiper::GossipRC(RouterContact rc)
  {
    auto* logicActor = m_router ? &m_router->logicActor() : nullptr;
    if (logicActor)
      co_await logicActor->schedule();
    // only distribute public routers
    if (not rc.IsPublicRouter())
      co_return;
    if (m_LinkManager == nullptr)
      co_return;
    const RouterID pubkey(rc.pubkey);
    // filter check
    if (m_Filter.Contains(pubkey))
      co_return;

    const auto now = time_now_ms();
    // is this our rc?
    if (IsOurRC(rc))
    {
      // should we gossip our rc?
      if (not ShouldGossipOurRC(now))
      {
        // nah drop it
        co_return;
      }
    }

    auto peers = co_await m_LinkManager->GetPeers(true);
    if (logicActor)
      co_await logicActor->schedule();

    if (m_Filter.Contains(pubkey))
      co_return;

    std::vector<RouterID> gossipTo;
    gossipTo.reserve(peers.size());
    for (const auto& peer : peers)
    {
      if (not peer.established)
        continue;
      if (not peer.rc.IsPublicRouter())
        continue;
      if (peer.rc.pubkey == pubkey)
        continue;
      gossipTo.emplace_back(peer.rc.pubkey);
    }

    if (gossipTo.empty())
      co_return;

    m_Filter.Insert(pubkey);
    if (IsOurRC(rc))
      m_LastGossipedOurRC = now;

    // send a GRCM as gossip method
    DHTImmediateMessage gossip;
    gossip.msgs.emplace_back(new dht::GotRouterMessage(dht::Key_t{}, 0, {rc}, false));

    // encode message once
    ILinkSession::Message_t encoded{};
    encoded.resize(MAX_LINK_MSG_SIZE / 2);
    auto storage = std::span<byte_t>(encoded);
    auto buf = storage;
    try
    {
      serialize::Encode(buf, gossip);
    }
    catch (const std::exception&)
    {
      co_return;
    }
    encoded.resize(llarp::span_consumed(storage, buf).size());

    std::unordered_set<RouterID> keys;
    // grab the keys we want to use
    std::sample(
        gossipTo.begin(), gossipTo.end(), std::inserter(keys, keys.end()), MaxGossipPeers, CSRNG{});

    const auto priority = gossip.Priority();
    for (const auto& peer : keys)
    {
      if (logicActor)
      {
        logicActor->dispatch(
            [lm = m_LinkManager, peer, msg = encoded, priority]() mutable -> runtime::Task<void> {
              (void)co_await lm->SendTo(peer, std::move(msg), priority);
            });
      }
      else
      {
        (void)co_await m_LinkManager->SendTo(peer, encoded, priority);
      }
    }
  }

}  // namespace llarp
