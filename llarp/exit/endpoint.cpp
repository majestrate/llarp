#include <llarp/util/alloc.h>
#include <llarp/exit/endpoint.hpp>

#include <llarp/handlers/exit.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp::exit
{
  namespace
  {
    auto logcat = log::Cat("llarp::exit::Endpoint");
  }

  Endpoint::Endpoint(
      const llarp::PubKey& remoteIdent,
      const llarp::path::HopHandler_ptr& beginPath,
      bool rewriteIP,
      net::ipv6addr_t ip,
      llarp::handlers::ExitEndpoint* parent)
      : createdAt{parent->Now()}
      , m_Parent{parent}
      , m_remoteSignKey{remoteIdent}
      , m_CurrentPath{beginPath}
      , m_IP{ip}
      , m_RewriteSource{rewriteIP}
  {
    m_LastActive = parent->Now();
  }

  Endpoint::~Endpoint()
  {
    if (m_CurrentPath)
      m_Parent->DelEndpointInfo(m_CurrentPath->RXID());
  }

  void
  Endpoint::Close()
  {
    m_Parent->RemoveExit(this);
  }

  bool
  Endpoint::UpdateLocalPath(const llarp::PathID_t& nextPath)
  {
    if (!m_Parent->UpdateEndpointPath(m_remoteSignKey, nextPath))
      return false;
    const RouterID us{m_Parent->GetRouter()->pubkey()};
    m_CurrentPath = m_Parent->GetRouter()->pathContext().GetByUpstream(us, nextPath);
    return true;
  }

  void
  Endpoint::Tick(llarp_time_t now)
  {
    (void)now;
    m_RxRate = 0;
    m_TxRate = 0;
  }

  bool
  Endpoint::IsExpired(llarp_time_t now) const
  {
    auto path = GetCurrentPath();
    if (path)
    {
      return path->Expired(now);
    }
    // if we don't have an underlying path we are considered expired
    return true;
  }

  bool
  Endpoint::ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const
  {
    if (m_CurrentPath)
      return m_CurrentPath->ExpiresSoon(now, dlt);
    return true;
  }

  bool
  Endpoint::LooksDead(llarp_time_t now, llarp_time_t timeout) const
  {
    if (ExpiresSoon(now, timeout))
      return true;
    auto path = GetCurrentPath();
    if (not path)
      return true;
    auto lastPing = path->LastRemoteActivityAt();
    if (lastPing == 0s || (now > lastPing && now - lastPing > timeout))
      return now > m_LastActive && now - m_LastActive > timeout;
    else if (lastPing > 0s)  // NOLINT
      return now > lastPing && now - lastPing > timeout;
    return lastPing > 0s;
  }

  bool
  Endpoint::QueueOutboundTraffic(
      PathID_t path, std::vector<byte_t> buf, uint64_t counter, service::ProtocolType t)
  {
    try
    {
      const service::ConvoTag tag{path.as_array()};
      if (t == service::ProtocolType::QUIC)
      {
        return false;
      }
      // queue overflow
      if (m_UpstreamQueue.size() > MaxUpstreamQueueSize)
        return false;

      llarp::net::IPPacket pkt{std::move(buf)};
      if (pkt.empty())
        return false;

      if (pkt.IsV6() && m_Parent->SupportsV6())
      {
        net::ipv6addr_t dst;
        if (m_RewriteSource)
          dst = m_Parent->GetIfAddr();
        else
          dst = pkt.dstv6();
        pkt.UpdateIPv6Address(m_IP, dst);
      }
      else if (pkt.IsV4() && !m_Parent->SupportsV6())
      {
        net::ipv4addr_t dst;
        if (m_RewriteSource)
          dst = net::TruncateV6(m_Parent->GetIfAddr());
        else
          dst = pkt.dstv4();
        pkt.UpdateIPv4Address(net::TruncateV6(m_IP), dst);
      }
      else
      {
        return false;
      }
      m_TxRate += pkt.size();
      m_UpstreamQueue.emplace(std::move(pkt), counter);
      m_LastActive = m_Parent->Now();
      return true;
    }
    catch (std::exception& ex)
    {
      log::warning(logcat, "QueueOutboundTraffic(): {}", ex.what());
      return false;
    }
  }

  bool
  Endpoint::QueueInboundTraffic(std::vector<byte_t> buf, service::ProtocolType type)
  {
    try
    {
      llarp::net::IPPacket pkt{std::move(buf)};
      if (pkt.empty())
        return false;

      net::ipv6addr_t src;
      if (m_RewriteSource)
        src = m_Parent->GetIfAddr();
      else
        src = pkt.srcv6();
      if (pkt.IsV6())
        pkt.UpdateIPv6Address(src, m_IP);
      else
        pkt.UpdateIPv4Address(net::TruncateV6(src), net::TruncateV6(m_IP));

      buf = pkt.steal();

      size_t queued = 0;
      for (const auto& [_, q] : m_DownstreamQueues)
        queued += q.size();
      if (queued >= MaxDownstreamQueue)
      {
        log::warning(logcat, "dropping exit downstream packet: queue full");
        return false;
      }

      const uint8_t queue_idx = buf.size() / llarp::routing::ExitPadSize;
      if (m_DownstreamQueues.find(queue_idx) == m_DownstreamQueues.end())
        m_DownstreamQueues.emplace(queue_idx, InboundTrafficQueue_t{});
      auto& queue = m_DownstreamQueues.at(queue_idx);
      if (queue.size() == 0)
      {
        queue.emplace_back();
        queue.back().protocol = type;
        return queue.back().PutBuffer(std::move(buf), m_Counter++);
      }
      auto& msg = queue.back();
      if (msg.Size() + buf.size() > llarp::routing::ExitPadSize)
      {
        queue.emplace_back();
        queue.back().protocol = type;
        return queue.back().PutBuffer(std::move(buf), m_Counter++);
      }
      msg.protocol = type;
      return msg.PutBuffer(std::move(buf), m_Counter++);
    }
    catch (std::exception& ex)
    {
      log::warning(logcat, "QueueInboundTraffic(): {}", ex.what());
      return false;
    }
  }

  bool
  Endpoint::Flush()
  {
    // flush upstream queue
    while (m_UpstreamQueue.size())
    {
      m_Parent->QueueOutboundTraffic(const_cast<net::IPPacket&>(m_UpstreamQueue.top().pkt).steal());
      m_UpstreamQueue.pop();
    }
    // flush downstream queue
    auto path = GetCurrentPath();
    bool sent = path != nullptr;
    if (path)
    {
      std::vector<routing::TransferTrafficMessage> batch;
      for (auto& item : m_DownstreamQueues)
      {
        auto& queue = item.second;
        while (queue.size())
        {
          m_RxRate += queue.front().Size();
          batch.emplace_back(std::move(queue.front()));
          queue.pop_front();
        }
      }
      if (not batch.empty())
      {
        sent = true;
        auto& actor = path->owningActor();
        actor.dispatch(
            [hop = std::move(path),
             msgs = std::move(batch),
             router = m_Parent->GetRouter()]() mutable -> runtime::Task<void> {
              for (auto& msg : msgs)
              {
                msg.S = hop->NextSeqNo();
                (void)co_await hop->SendRoutingMessage(msg, router);
              }
            });
      }
    }
    for (auto& item : m_DownstreamQueues)
      item.second.clear();
    return sent;
  }

  llarp::path::HopHandler_ptr
  Endpoint::GetCurrentPath() const
  {
    return m_CurrentPath;
  }

  const llarp::PubKey&
  Endpoint::PubKey() const
  {
    return m_remoteSignKey;
  }

  uint64_t
  Endpoint::TxRate() const
  {
    return m_TxRate;
  }

  uint64_t
  Endpoint::RxRate() const
  {
    return m_RxRate;
  }

  net::ipv6addr_t
  Endpoint::LocalIP() const
  {
    return m_IP;
  }

  Endpoint::UpstreamBuffer::UpstreamBuffer(llarp::net::IPPacket p, uint64_t c)
      : pkt{std::move(p)}, counter(c)
  {}

  bool
  Endpoint::UpstreamBuffer::operator>(const UpstreamBuffer& other) const
  {
    return counter > other.counter;
  }
}  // namespace llarp::exit
