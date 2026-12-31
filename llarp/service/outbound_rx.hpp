#pragma once

#include <llarp/path/path.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/util/time.hpp>

#include <functional>
#include <memory>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::service
{
  struct Endpoint;
  struct IDataHandler;
  struct ProtocolFrame;

  /// Handles inbound hidden service frames (fast path, worker-actor R!=0
  /// verification/decryption, dead-session reset frames, and inbound liveness tracking).
  struct OutboundRX
  {
    struct Hooks
    {
      std::function<std::shared_ptr<void>()> selfRef;
      std::function<bool()> isStopped;
      std::function<ConvoTag()> currentConvoTag;
      std::function<bool()> awaitingAuth;
      std::function<void(AuthResult)> resolveAuth;
    };

    OutboundRX(Endpoint& endpoint, IDataHandler& dataHandler, AbstractRouter& router, Hooks hooks);

    llarp_time_t lastInboundTraffic = 0s;
    llarp_time_t lastDeadResetAt = 0s;
    bool gotInboundTraffic = false;

    void
    MarkInboundTrafficVerified(llarp_time_t now);

    bool
    ShouldKeepAlive(llarp_time_t now, llarp_time_t sendTimeout, llarp_time_t lastKeepAliveAt) const;

    bool
    HandleStoppedFrame(path::Path_ptr p, const ProtocolFrame& frame);

    runtime::Task<bool>
    HandlePathFrame(path::Path_ptr p, ProtocolFrame&& frame);

    bool
    HandlePathFrameFast(path::Path_ptr p, ProtocolFrame&& frame);

    runtime::Task<void>
    HandleFrame(path::Path_ptr p, ProtocolFrame frame);

   private:
    Endpoint& m_Endpoint;
    IDataHandler& m_DataHandler;
    AbstractRouter& m_Router;
    Hooks m_Hooks;
  };

}  // namespace llarp::service
