#pragma once

#include <llarp/crypto/types.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/protocol.hpp>

namespace llarp
{
  struct AbstractRouter;
}

namespace llarp::service
{
  struct AsyncKeyExchange : public std::enable_shared_from_this<AsyncKeyExchange>
  {
    EventLoop_ptr loop;
    SharedSecret sharedKey;
    ServiceInfo m_remote;
    const Identity& m_LocalIdentity;
    ProtocolMessage msg;
    Introduction intro;
    const PQPubKey introPubKey;
    Introduction remoteIntro;
    IDataHandler* handler;
    ConvoTag tag;

    AsyncKeyExchange(
        EventLoop_ptr l,
        ServiceInfo r,
        const Identity& localident,
        const PQPubKey& introsetPubKey,
        const Introduction& remote,
        IDataHandler* h,
        const ConvoTag& t,
        ProtocolType proto);

    /// Encrypt protocol message into protocol frame on a worker thread, register session state
    /// on the event loop, and return the encrypted frame (or nullptr on failure).
    runtime::Task<std::shared_ptr<ProtocolFrame>>
    EncryptAsync(AbstractRouter* router, std::shared_ptr<ProtocolFrame> frame);
  };

}  // namespace llarp::service
