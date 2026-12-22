#pragma once

#include <llarp/util/decaying_hashset.hpp>
#include <llarp/router/i_gossiper.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp
{
  struct RCGossiper : public I_RCGossiper
  {
    RCGossiper();

    ~RCGossiper() override = default;

    runtime::Task<void>
    GossipRC(RouterContact rc) override;

    void
    Decay(Time_t now) override;

    bool
    ShouldGossipOurRC(Time_t now) const override;

    bool
    IsOurRC(const RouterContact& rc) const override;

    void
    Init(ILinkManager*, const RouterID&, AbstractRouter*);

    void
    Forget(const RouterID& router) override;

    TimePoint_t
    NextGossipAt() const override;

    std::optional<TimePoint_t>
    LastGossipAt() const override;

   private:
    RouterID m_OurRouterID;
    Time_t m_LastGossipedOurRC = 0s;
    ILinkManager* m_LinkManager = nullptr;
    util::DecayingHashSet<RouterID> m_Filter;

    AbstractRouter* m_router;
  };
}  // namespace llarp
