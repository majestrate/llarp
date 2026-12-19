#pragma once

#include <llarp/link/server.hpp>
#include <llarp/config/key_manager.hpp>
#include <llarp/ev/ev.hpp>
#include "session.hpp"
#include <memory>

namespace llarp::dtls
{
  struct LinkLayer final : public ILinkLayer
  {
    LinkLayer(
        std::shared_ptr<KeyManager> keyManager,
        std::shared_ptr<EventLoop> loop,
        ILinkEventHandler& events,
        runtime::Actor& worker,
        bool permitInbound);

    std::shared_ptr<ILinkSession>
    NewOutboundSession(const RouterContact& rc, const AddressInfo& ai) override;

    std::string_view
    Name() const override;

    uint16_t
    Rank() const override;

    runtime::FireAndForget
    RunRecvLoop() override;

   private:
    bool m_Inbound;

    std::shared_ptr<Session>
    SessionForAddr(const SockAddr& addr) const;
  };

  using LinkLayer_ptr = std::shared_ptr<LinkLayer>;
}  // namespace llarp::dtls
