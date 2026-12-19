#include <llarp/util/alloc.h>
#include "path.hpp"

#include <llarp/dht/context.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include "path_context.hpp"
#include "transit_hop.hpp"
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>

#include <oxenc/endian.h>
#include <algorithm>

namespace llarp::path
{
  namespace
  {
    runtime::Task<bool>
    ReadyBool(bool v)
    {
      co_return v;
    }
  }  // namespace

  std::string
  TransitHopInfo::ToString() const
  {
    return fmt::format(
        "[TransitHopInfo tx={} rx={} upstream={} downstream={}]",
        PathID_t{txID},
        PathID_t{rxID},
        RouterID{upstream},
        RouterID{downstream});
  }

  TransitHop::TransitHop(runtime::Actor& actor) : IHopHandler{}, m_Actor{actor}
  {}

  bool
  TransitHop::Expired(llarp_time_t now) const
  {
    return destroy || (now >= ExpireTime());
  }

  llarp_time_t
  TransitHop::ExpireTime() const
  {
    return started + lifetime;
  }

  bool
  TransitHop::HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r)
  {
    auto msg = std::make_shared<LR_StatusMessage>(frames);
    msg->status = status;
    msg->pathid = info.rxID;

    // TODO: add to IHopHandler some notion of "path status"

    const uint64_t ourStatus = LR_StatusRecord::SUCCESS;

    msg->AddFrame(pathKey, ourStatus);
    LR_StatusMessage::QueueSendMessage(r, info.downstream, msg, shared_from_this());
    return true;
  }

  TransitHopInfo::TransitHopInfo(const RouterID& down, const LR_CommitRecord& record)
      : txID(record.txid), rxID(record.rxid), upstream(record.nextHop), downstream(down)
  {}

  runtime::Task<bool>
  TransitHop::SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r)
  {
    if (!IsEndpoint(r->PublicKey()))
      return ReadyBool(false);

    std::array<byte_t, MAX_LINK_MSG_SIZE - 128> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    if (!msg.BEncode(buf))
    {
      llarp::LogError("failed to encode routing message");
      return ReadyBool(false);
    }
    TunnelNonce N;
    Randomize(N);
    buf = llarp::span_consumed(buf_storage, buf);
    // pad to nearest MESSAGE_PAD_SIZE bytes
    auto dlt = buf.size() % pad_size;
    if (dlt)
    {
      dlt = pad_size - dlt;
      CryptoManager::instance()->randbytes(buf_storage.data() + buf.size(), dlt);
      buf = buf_storage.first(buf.size() + dlt);
    }
    std::vector<byte_t> payload(buf.begin(), buf.end());
    return HandleDownstream(std::move(payload), N, r);
  }

  void
  TransitWorker::RunDownstream()
  {
    util::SetThreadName("llarp-down");
    while (m_DownstreamSubmit.enabled())
    {
      auto maybe = m_DownstreamSubmit.popFrontWithTimeout(1s);
      if (not maybe)
        continue;
      auto& ev = maybe->second;
      auto transit_hop_ptr = maybe->first.lock();
      RelayDownstreamMessage msg{};
      const std::span<byte_t> buf(ev.first);
      msg.pathid = PathID_t{transit_hop_ptr->info.rxID};
      msg.Y = ev.second ^ transit_hop_ptr->nonceXOR;
      CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
      msg.X = buf;
      if (m_DownstreamGather.tryPushBack(std::make_pair(maybe->first, msg))
          == thread::QueueReturn::Success)
        m_Wakeup->Trigger();
    }
  }

  void
  TransitWorker::RunUpstream()
  {
    util::SetThreadName("llarp-up");
    while (m_UpstreamSubmit.enabled())
    {
      auto maybe = m_UpstreamSubmit.popFrontWithTimeout(1s);
      if (not maybe)
        continue;
      auto transit_hop_ptr = maybe->first.lock();
      auto& ev = maybe->second;
      const std::span<byte_t> buf(ev.first);
      RelayUpstreamMessage msg{};
      CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
      msg.pathid = PathID_t{transit_hop_ptr->info.txID};
      msg.Y = ev.second ^ TunnelNonce{transit_hop_ptr->nonceXOR};
      msg.X = buf;
      if (m_UpstreamGather.tryPushBack(std::make_pair(maybe->first, msg))
          == thread::QueueReturn::Success)
        m_Wakeup->Trigger();
    }
  }

  void
  TransitWorker::Gather()
  {
    auto* r = m_PathContext.Router();

    std::unordered_map<TransitHop_ptr, std::vector<RelayUpstreamMessage>> upstream;
    while (auto maybe = m_UpstreamGather.tryPopFront())
    {
      if (auto transit_hop = maybe->first.lock())
      {
        upstream[transit_hop].emplace_back(std::move(maybe->second));
      }
    }

    for (auto& [ptr, msgs] : upstream)
      ptr->HandleAllUpstream(std::move(msgs), r);

    std::unordered_map<TransitHop_ptr, std::vector<RelayDownstreamMessage>> downstream;
    while (auto maybe = m_DownstreamGather.tryPopFront())
    {
      if (auto transit_hop = maybe->first.lock())
      {
        downstream[transit_hop].emplace_back(std::move(maybe->second));
      }
    }
    for (auto& [ptr, msgs] : downstream)
      ptr->HandleAllDownstream(std::move(msgs), r);
    r->TriggerPump();
  }

  // handle data in upstream direction
  runtime::Task<bool>
  TransitHop::HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r)
  {
    auto self = shared_from_this();
    co_await owningActor().schedule();
    TrafficEvent_t pkt{std::move(X), Y};
    r->transitWorker().SubmitUpstream(weak_from_this(), std::move(pkt));
    co_return true;
  }

  // handle data in downstream direction
  runtime::Task<bool>
  TransitHop::HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r)
  {
    auto self = shared_from_this();
    co_await owningActor().schedule();
    TrafficEvent_t pkt{std::move(X), Y};
    r->transitWorker().SubmitDownstream(weak_from_this(), std::move(pkt));
    co_return true;
  }

  void
  TransitWorker::SubmitDownstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    m_DownstreamSubmit.tryPushBack(std::make_pair(hop, ev));
  }

  void
  TransitWorker::SubmitUpstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    m_UpstreamSubmit.tryPushBack(std::make_pair(hop, ev));
  }

  void
  TransitWorker::Start(size_t upstream_threads, size_t downstream_threads)
  {
    if (upstream_threads == 0)
      upstream_threads = 1;
    if (downstream_threads == 0)
      downstream_threads = 1;

    while (upstream_threads > 0)
    {
      m_Threads.emplace_back([self = this]() { self->RunUpstream(); });
      upstream_threads--;
    }
    while (downstream_threads > 0)
    {
      m_Threads.emplace_back([self = this]() { self->RunDownstream(); });
      downstream_threads--;
    }
  }

  TransitWorker::TransitWorker(PathContext& ctx, const EventLoop_ptr& loop)
      : m_UpstreamSubmit{queue_length}
      , m_UpstreamGather{queue_length}
      , m_DownstreamSubmit{queue_length}
      , m_DownstreamGather{queue_length}
      , m_PathContext{ctx}
  {
    m_Wakeup = loop->make_waker();
    RunWakeupLoop();
  }

  runtime::FireAndForget
  TransitWorker::RunWakeupLoop()
  {
    auto waker = m_Wakeup;
    while (waker && co_await waker->Wait())
      GatherOnLogic();
  }

  runtime::FireAndForget
  TransitWorker::GatherOnLogic()
  {
    if (auto* router = m_PathContext.Router())
      co_await router->logicActor().schedule();
    Gather();
  }

  TransitWorker::~TransitWorker()
  {
    if (m_Wakeup)
      m_Wakeup->Stop();
    m_UpstreamSubmit.disable();
    m_DownstreamSubmit.disable();
    for (auto& th : m_Threads)
      th.join();
  }

  runtime::FireAndForget
  TransitHop::HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    co_await owningActor().schedule();
    if (IsEndpoint(r->PublicKey()))
    {
      for (const auto& msg : msgs)
      {
        const std::span<const byte_t> buf{msg.X.data(), msg.X.size()};
        if (!r->ParseRoutingMessageBuffer(buf, this, info.rxID))
        {
          LogWarn("invalid upstream data on endpoint ", info);
        }
        m_LastActivity = r->Now();
      }
      co_return;
    }
    for (const auto& msg : msgs)
    {
      llarp::LogDebug(
          "relay ", msg.X.size(), " bytes upstream from ", info.downstream, " to ", info.upstream);
      runtime::detach(r->SendToOrQueue(info.upstream, msg));
    }
  }

  runtime::FireAndForget
  TransitHop::HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    co_await owningActor().schedule();
    for (const auto& msg : msgs)
    {
      llarp::LogDebug(
          "relay ",
          msg.X.size(),
          " bytes downstream from ",
          info.upstream,
          " to ",
          info.downstream);
      runtime::detach(r->SendToOrQueue(info.downstream, msg));
    }
  }

  /// this is where a DHT message is handled at the end of a path, that is,
  /// where a SNode receives a DHT message from a client along a path.
  bool
  TransitHop::HandleDHTMessage(const llarp::dht::IMessage& msg, AbstractRouter* r)
  {
    return r->dht()->impl->RelayRequestForPath(info.rxID, msg);
  }

  bool
  TransitHop::HandlePathLatencyMessage(
      const llarp::routing::PathLatencyMessage& msg, AbstractRouter* r)
  {
    llarp::routing::PathLatencyMessage reply;
    reply.L = msg.T;
    reply.S = msg.S;
    runtime::detach(SendRoutingMessage(reply, r));
    return true;
  }

  bool
  TransitHop::HandlePathConfirmMessage(
      [[maybe_unused]] const llarp::routing::PathConfirmMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    llarp::LogWarn("unwarranted path confirm message on ", info);
    return false;
  }

  bool
  TransitHop::HandleDataDiscardMessage(
      [[maybe_unused]] const llarp::routing::DataDiscardMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    llarp::LogWarn("unwarranted path data discard message on ", info);
    return false;
  }

  bool
  TransitHop::HandleObtainExitMessage(
      const llarp::routing::ObtainExitMessage& msg, AbstractRouter* r)
  {
    if (msg.Verify() && r->exitContext().ObtainNewExit(msg.I, info.rxID, msg.E != 0))
    {
      llarp::routing::GrantExitMessage grant;
      grant.S = NextSeqNo();
      grant.T = msg.T;
      if (!grant.Sign(r->identity()))
      {
        llarp::LogError("Failed to sign grant exit message");
        return false;
      }
      runtime::detach(SendRoutingMessage(grant, r));
      return true;
    }
    // TODO: exponential backoff
    // TODO: rejected policies
    llarp::routing::RejectExitMessage reject;
    reject.S = NextSeqNo();
    reject.T = msg.T;
    if (!reject.Sign(r->identity()))
    {
      llarp::LogError("Failed to sign reject exit message");
      return false;
    }
    runtime::detach(SendRoutingMessage(reject, r));
    return true;
  }

  bool
  TransitHop::HandleCloseExitMessage(const llarp::routing::CloseExitMessage& msg, AbstractRouter* r)
  {
    const llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    auto ep = r->exitContext().FindEndpointForPath(info.rxID);
    if (ep && msg.Verify(ep->PubKey()))
    {
      llarp::routing::CloseExitMessage reply;
      reply.Y = msg.Y;
      reply.S = NextSeqNo();
      if (reply.Sign(r->identity()))
      {
        [](std::shared_ptr<TransitHop> self,
           runtime::Task<bool> sendTask,
           auto endpoint,
           llarp::routing::DataDiscardMessage discardMsg,
           AbstractRouter* router) -> runtime::FireAndForget {
          if (co_await std::move(sendTask))
          {
            co_await router->logicActor().schedule();
            endpoint->Close();
            co_return;
          }
          co_await self->SendRoutingMessage(discardMsg, router);
        }(shared_from_this(), SendRoutingMessage(reply, r), ep, discard, r);
        return true;
      }
    }
    runtime::detach(SendRoutingMessage(discard, r));
    return true;
  }

  bool
  TransitHop::HandleUpdateExitVerifyMessage(
      const llarp::routing::UpdateExitVerifyMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    llarp::LogError("unwarranted exit verify on ", info);
    return false;
  }

  bool
  TransitHop::HandleUpdateExitMessage(
      const llarp::routing::UpdateExitMessage& msg, AbstractRouter* r)
  {
    auto ep = r->exitContext().FindEndpointForPath(msg.P);
    if (ep)
    {
      if (!msg.Verify(ep->PubKey()))
        return false;

      if (ep->UpdateLocalPath(info.rxID))
      {
        llarp::routing::UpdateExitVerifyMessage reply;
        reply.T = msg.T;
        reply.S = NextSeqNo();
        runtime::detach(SendRoutingMessage(reply, r));
        return true;
      }
    }
    // on fail tell message was discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    runtime::detach(SendRoutingMessage(discard, r));
    return true;
  }

  bool
  TransitHop::HandleRejectExitMessage(
      const llarp::routing::RejectExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    llarp::LogError(info, " got unwarranted RXM");
    return false;
  }

  bool
  TransitHop::HandleGrantExitMessage(const llarp::routing::GrantExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    llarp::LogError(info, " got unwarranted GXM");
    return false;
  }

  bool
  TransitHop::HandleTransferTrafficMessage(
      const llarp::routing::TransferTrafficMessage& msg, AbstractRouter* r)
  {
    auto endpoint = r->exitContext().FindEndpointForPath(info.rxID);
    if (endpoint)
    {
      bool sent = true;
      for (const auto& pkt : msg.X)
      {
        // check short packet buffer
        if (pkt.size() <= 8)
          continue;
        auto counter = oxenc::load_big_to_host<uint64_t>(pkt.data());
        std::vector<byte_t> buf{pkt.data() + 8, pkt.data() + pkt.size()};
        sent = endpoint->QueueOutboundTraffic(info.rxID, buf, counter, msg.protocol) and sent;
      }
      return sent;
    }

    llarp::LogError("No exit endpoint on ", info);
    // discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    runtime::detach(SendRoutingMessage(discard, r));
    return true;
  }

  bool
  TransitHop::HandlePathTransferMessage(
      const llarp::routing::PathTransferMessage& msg, AbstractRouter* r)
  {
    auto path = r->pathContext().GetPathForTransfer(msg.P);
    llarp::routing::DataDiscardMessage discarded{msg.P, msg.S};
    if (path == nullptr || msg.T.F != info.txID)
    {
      runtime::detach(SendRoutingMessage(discarded, r));
      return true;
    }
    // send routing message
    [](std::shared_ptr<TransitHop> self,
       runtime::Task<bool> transferTask,
       llarp::routing::DataDiscardMessage discardMsg,
       AbstractRouter* router) -> runtime::FireAndForget {
      if (not co_await std::move(transferTask))
        co_await self->SendRoutingMessage(discardMsg, router);
    }(shared_from_this(), path->SendRoutingMessage(msg.T, r), discarded, r);
    return true;
  }

  std::string
  TransitHop::ToString() const
  {
    return fmt::format(
        "[TransitHop {} started={} lifetime={}", info, started.count(), lifetime.count());
  }

  void
  TransitHop::Stop()
  {}

  void
  TransitHop::SetSelfDestruct()
  {
    destroy = true;
  }

  void
  TransitHop::QueueDestroySelf(AbstractRouter* /*r*/)
  {
    [](std::shared_ptr<TransitHop> self) -> runtime::FireAndForget {
      co_await self->owningActor().schedule();
      self->SetSelfDestruct();
    }(shared_from_this());
  }
}  // namespace llarp::path
