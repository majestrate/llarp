#include <llarp/util/alloc.h>
#include <llarp/path/path.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/exit/context.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/link/i_link_manager.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>
#include <llarp/serialize.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_latency_message.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>

#include <llarp/encoding/endian.hpp>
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

  runtime::Task<bool>
  TransitHop::HandleLRSM(uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r)
  {
    auto msg = std::make_shared<LR_StatusMessage>(frames);
    msg->status = status;
    msg->pathid = info.rxID;

    // TODO: add to IHopHandler some notion of "path status"

    const uint64_t ourStatus = LR_StatusRecord::SUCCESS;

    msg->AddFrame(pathKey, ourStatus);
    co_await LR_StatusMessage::QueueSendMessage(
        r, info.downstream, std::move(msg), shared_from_this());
    co_return true;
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
    try
    {
      serialize::Encode(buf, msg);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "failed to encode routing message");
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
    auto process = [this](auto& item) -> bool {
      auto& ev = item.second;
      auto transit_hop_ptr = item.first.lock();
      if (not transit_hop_ptr)
        return false;
      RelayDownstreamMessage msg{};
      const std::span<byte_t> buf(ev.first);
      msg.pathid = PathID_t{transit_hop_ptr->info.rxID};
      msg.Y = ev.second ^ transit_hop_ptr->nonceXOR;
      CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
      msg.X = buf;
      return m_DownstreamGather.tryPushBack(std::make_pair(std::move(item.first), std::move(msg)))
          == thread::QueueReturn::Success;
    };

    while (auto maybe = m_DownstreamSubmit.popFrontOrDisabled())
    {
      bool pushed = process(*maybe);
      while (auto next = m_DownstreamSubmit.tryPopFront())
        pushed = process(*next) or pushed;
      if (pushed)
        TriggerGather();
    }
  }

  void
  TransitWorker::RunUpstream()
  {
    util::SetThreadName("llarp-up");
    auto process = [this](auto& item) -> bool {
      auto transit_hop_ptr = item.first.lock();
      if (not transit_hop_ptr)
        return false;
      auto& ev = item.second;
      const std::span<byte_t> buf(ev.first);
      RelayUpstreamMessage msg{};
      CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
      msg.pathid = PathID_t{transit_hop_ptr->info.txID};
      msg.Y = ev.second ^ TunnelNonce{transit_hop_ptr->nonceXOR};
      msg.X = buf;
      return m_UpstreamGather.tryPushBack(std::make_pair(std::move(item.first), std::move(msg)))
          == thread::QueueReturn::Success;
    };

    while (auto maybe = m_UpstreamSubmit.popFrontOrDisabled())
    {
      bool pushed = process(*maybe);
      while (auto next = m_UpstreamSubmit.tryPopFront())
        pushed = process(*next) or pushed;
      if (pushed)
        TriggerGather();
    }
  }

  runtime::Task<void>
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
      co_await ptr->HandleAllUpstream(std::move(msgs), r);

    std::unordered_map<TransitHop_ptr, std::vector<RelayDownstreamMessage>> downstream;
    while (auto maybe = m_DownstreamGather.tryPopFront())
    {
      if (auto transit_hop = maybe->first.lock())
      {
        downstream[transit_hop].emplace_back(std::move(maybe->second));
      }
    }
    for (auto& [ptr, msgs] : downstream)
      co_await ptr->HandleAllDownstream(std::move(msgs), r);
  }

  // handle data in upstream direction
  runtime::Task<bool>
  TransitHop::HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r)
  {
    TrafficEvent_t pkt{std::move(X), Y};
    r->transitWorker().SubmitUpstream(weak_from_this(), std::move(pkt));
    co_return true;
  }

  // handle data in downstream direction
  runtime::Task<bool>
  TransitHop::HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r)
  {
    TrafficEvent_t pkt{std::move(X), Y};
    r->transitWorker().SubmitDownstream(weak_from_this(), std::move(pkt));
    co_return true;
  }

  void
  TransitWorker::SubmitDownstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    if (m_Actor.on_actor())
    {
      if (auto transit_hop_ptr = hop.lock())
      {
        RelayDownstreamMessage msg{};
        const std::span<byte_t> buf(ev.first);
        msg.pathid = PathID_t{transit_hop_ptr->info.rxID};
        msg.Y = ev.second ^ transit_hop_ptr->nonceXOR;
        CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
        msg.X = buf;
        if (m_DownstreamGather.tryPushBack(std::make_pair(std::move(hop), std::move(msg)))
            == thread::QueueReturn::Success)
          TriggerGather();
      }
      return;
    }
    m_DownstreamSubmit.tryPushBack(std::make_pair(std::move(hop), std::move(ev)));
  }

  void
  TransitWorker::SubmitUpstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev)
  {
    if (m_Actor.on_actor())
    {
      if (auto transit_hop_ptr = hop.lock())
      {
        const std::span<byte_t> buf(ev.first);
        RelayUpstreamMessage msg{};
        CryptoManager::instance()->xchacha20(buf, transit_hop_ptr->pathKey, ev.second);
        msg.pathid = PathID_t{transit_hop_ptr->info.txID};
        msg.Y = ev.second ^ TunnelNonce{transit_hop_ptr->nonceXOR};
        msg.X = buf;
        if (m_UpstreamGather.tryPushBack(std::make_pair(std::move(hop), std::move(msg)))
            == thread::QueueReturn::Success)
          TriggerGather();
      }
      return;
    }
    m_UpstreamSubmit.tryPushBack(std::make_pair(std::move(hop), std::move(ev)));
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

  TransitWorker::TransitWorker(PathContext& ctx, runtime::Actor& actor)
      : m_UpstreamSubmit{queue_length}
      , m_UpstreamGather{queue_length}
      , m_DownstreamSubmit{queue_length}
      , m_DownstreamGather{queue_length}
      , m_PathContext{ctx}
      , m_Actor{actor}
  {}

  void
  TransitWorker::TriggerGather()
  {
    if (not m_GatherScheduled.exchange(true, std::memory_order_acq_rel))
      m_Actor.dispatch([this] { return GatherLoop(); });
  }

  runtime::Task<void>
  TransitWorker::GatherLoop()
  {
    if (not co_await m_Actor.defer())
    {
      m_GatherScheduled.store(false, std::memory_order_release);
      co_return;
    }
    while (true)
    {
      co_await Gather();
      m_GatherScheduled.store(false, std::memory_order_release);
      if (m_UpstreamGather.empty() and m_DownstreamGather.empty())
        co_return;
      if (m_GatherScheduled.exchange(true, std::memory_order_acq_rel))
        co_return;
    }
  }

  TransitWorker::~TransitWorker()
  {
    m_UpstreamSubmit.disable();
    m_DownstreamSubmit.disable();
    for (auto& th : m_Threads)
      th.join();
  }

  runtime::Task<void>
  TransitHop::HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    if (not co_await owningActor().schedule())
      co_return;
    if (IsEndpoint(r->PublicKey()))
    {
      for (const auto& msg : msgs)
      {
        const std::span<const byte_t> buf{msg.X.data(), msg.X.size()};
        if (not co_await r->ParseRoutingMessageBuffer(buf, this, info.rxID))
        {
          log::warning(logcat, "invalid upstream data on endpoint {}", info);
        }
        if (not co_await owningActor().schedule())
          co_return;
        m_LastActivity = r->Now();
      }
      co_return;
    }
    std::vector<const ILinkMessage*> batch;
    batch.reserve(msgs.size());
    for (const auto& msg : msgs)
    {
      log::debug(
          logcat,
          "relay {} bytes upstream from {} to {}",
          msg.X.size(),
          info.downstream,
          info.upstream);
      batch.push_back(&msg);
    }
    co_await r->QueueManyToOrQueue(info.upstream, batch);
  }

  runtime::Task<void>
  TransitHop::HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r)
  {
    auto self = shared_from_this();
    if (not co_await owningActor().schedule())
      co_return;
    std::vector<const ILinkMessage*> batch;
    batch.reserve(msgs.size());
    for (const auto& msg : msgs)
    {
      log::debug(
          logcat,
          "relay {} bytes downstream from {} to {}",
          msg.X.size(),
          info.upstream,
          info.downstream);
      batch.push_back(&msg);
    }
    co_await r->QueueManyToOrQueue(info.downstream, batch);
  }

  /// this is where a DHT message is handled at the end of a path, that is,
  /// where a SNode receives a DHT message from a client along a path.
  runtime::Task<bool>
  TransitHop::HandleDHTMessage(const llarp::dht::IMessage& msg, AbstractRouter* r)
  {
    co_return co_await r->dht()->impl->RelayRequestForPath(info.rxID, msg);
  }

  runtime::Task<bool>
  TransitHop::HandlePathLatencyMessage(
      const llarp::routing::PathLatencyMessage& msg, AbstractRouter* r)
  {
    llarp::routing::PathLatencyMessage reply;
    reply.L = msg.T;
    reply.S = msg.S;
    co_return co_await SendRoutingMessage(reply, r);
  }

  runtime::Task<bool>
  TransitHop::HandlePathConfirmMessage(
      [[maybe_unused]] const llarp::routing::PathConfirmMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    log::warning(logcat, "unwarranted path confirm message on {}", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleDataDiscardMessage(
      [[maybe_unused]] const llarp::routing::DataDiscardMessage& msg,
      [[maybe_unused]] AbstractRouter* r)
  {
    log::warning(logcat, "unwarranted path data discard message on {}", info);
    co_return false;
  }

  runtime::Task<bool>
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
        log::error(logcat, "Failed to sign grant exit message");
        co_return false;
      }
      co_return co_await SendRoutingMessage(grant, r);
    }
    // TODO: exponential backoff
    // TODO: rejected policies
    llarp::routing::RejectExitMessage reject;
    reject.S = NextSeqNo();
    reject.T = msg.T;
    if (!reject.Sign(r->identity()))
    {
      log::error(logcat, "Failed to sign reject exit message");
      co_return false;
    }
    co_return co_await SendRoutingMessage(reject, r);
  }

  runtime::Task<bool>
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
        if (co_await SendRoutingMessage(reply, r))
        {
          co_await r->logicActor().schedule();
          ep->Close();
          co_return true;
        }
        co_return co_await SendRoutingMessage(discard, r);
      }
    }
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandleUpdateExitVerifyMessage(
      const llarp::routing::UpdateExitVerifyMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "unwarranted exit verify on {}", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleUpdateExitMessage(
      const llarp::routing::UpdateExitMessage& msg, AbstractRouter* r)
  {
    auto ep = r->exitContext().FindEndpointForPath(msg.P);
    if (ep)
    {
      if (!msg.Verify(ep->PubKey()))
        co_return false;

      if (ep->UpdateLocalPath(info.rxID))
      {
        llarp::routing::UpdateExitVerifyMessage reply;
        reply.T = msg.T;
        reply.S = NextSeqNo();
        co_return co_await SendRoutingMessage(reply, r);
      }
    }
    // on fail tell message was discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandleRejectExitMessage(
      const llarp::routing::RejectExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted RXM", info);
    co_return false;
  }

  runtime::Task<bool>
  TransitHop::HandleGrantExitMessage(const llarp::routing::GrantExitMessage& msg, AbstractRouter* r)
  {
    (void)msg;
    (void)r;
    log::error(logcat, "{} got unwarranted GXM", info);
    co_return false;
  }

  runtime::Task<bool>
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
        auto counter = llarp::load_big_to_host<uint64_t>(pkt.data());
        std::vector<byte_t> buf{pkt.data() + 8, pkt.data() + pkt.size()};
        sent = endpoint->QueueOutboundTraffic(info.rxID, buf, counter, msg.protocol) and sent;
      }
      co_return sent;
    }

    log::error(logcat, "No exit endpoint on {}", info);
    // discarded
    llarp::routing::DataDiscardMessage discard(info.rxID, msg.S);
    co_return co_await SendRoutingMessage(discard, r);
  }

  runtime::Task<bool>
  TransitHop::HandlePathTransferMessage(
      const llarp::routing::PathTransferMessage& msg, AbstractRouter* r)
  {
    auto path = r->pathContext().GetPathForTransfer(msg.P);
    llarp::routing::DataDiscardMessage discarded{msg.P, msg.S};
    if (path == nullptr || msg.T.F != info.txID)
    {
      co_return co_await SendRoutingMessage(discarded, r);
    }
    if (not co_await path->SendRoutingMessage(msg.T, r))
      co_return co_await SendRoutingMessage(discarded, r);
    co_return true;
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
    owningActor().dispatch([self = shared_from_this()] { self->SetSelfDestruct(); });
  }
}  // namespace llarp::path
