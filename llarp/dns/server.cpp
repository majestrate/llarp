#include <llarp/util/alloc.h>
#include <llarp/dns/server.hpp>
#include <llarp/constants/platform.hpp>
#include <llarp/vpn/i_packet_sink.hpp>
#include <llarp/dns/dns.hpp>
#include <iterator>
#include <llarp/crypto/crypto.hpp>
#include <array>
#include <stdexcept>
#include <utility>
#include <llarp/ev/tcp_handle.hpp>
#include <llarp/ev/udp_handle.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/completion_promise.hpp>
#include <atomic>
#include <optional>
#include <memory>
#include <chrono>
#include <unordered_map>
#include <fmt/core.h>
#include <llarp/util/logging.hpp>
#include <llarp/dns/sd_platform.hpp>
#include <llarp/dns/nm_platform.hpp>
#include <llarp/dns/apple_platform.hpp>
#include <algorithm>

namespace llarp::dns
{
  Message&
  QueryJob_Base::Underlying()
  {
    return m_Query;
  }

  const Message&
  QueryJob_Base::Underlying() const
  {
    return m_Query;
  }

  bool
  PacketSource_Wrapper::WouldLoop(const SockAddr& to, const SockAddr& from) const
  {
    if (auto ptr = m_Wrapped.lock())
      return ptr->WouldLoop(to, from);
    return true;
  }

  runtime::Task<void>
  PacketSource_Wrapper::SendTo(
      const SockAddr& to, const SockAddr& from, std::span<const byte_t> buf) const
  {
    if (not m_Sink)
      co_return;
    auto pkt = net::IPPacket::make_udp(from, to, buf);
    if (pkt.empty())
      co_return;
    const std::array<std::span<const byte_t>, 1> batch{pkt.ConstBuffer()};
    co_await m_Sink->WritePackets(batch);
  }

  void
  PacketSource_Wrapper::Stop()
  {
    if (auto ptr = m_Wrapped.lock())
      ptr->Stop();
  }

  std::optional<SockAddr>
  PacketSource_Wrapper::BoundOn() const
  {
    if (auto ptr = m_Wrapped.lock())
      return ptr->BoundOn();
    return std::nullopt;
  }

  runtime::Task<void>
  QueryJob::SendReply(std::span<const byte_t> replyBuf)
  {
    co_await src->SendTo(asker, resolver, replyBuf);
  }

  bool
  Resolver_Base::operator<(const Resolver_Base& other) const
  {
    return Rank() < other.Rank();
  }

  bool
  Resolver_Base::operator>(const Resolver_Base& other) const
  {
    return Rank() > other.Rank();
  }

  std::optional<SockAddr>
  Resolver_Base::GetLocalAddr() const
  {
    return std::nullopt;
  }
  static auto logcat = log::Cat("dns");

  runtime::Task<void>
  QueryJob_Base::Cancel()
  {
    Message reply{m_Query};
    reply.AddServFail();
    std::optional<OwnedBuffer> buf;
    try
    {
      buf.emplace(reply.ToBuffer());
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to encode dns servfail reply: {}", e.what());
      co_return;
    }
    co_await SendReply(*buf);
  }

  /// sucks up udp packets from a bound socket and feeds it to a server
  class UDPReader : public PacketSource_Base, public std::enable_shared_from_this<UDPReader>
  {
    std::weak_ptr<Server> m_DNS;
    EventLoop_ptr m_Loop;
    std::shared_ptr<llarp::UDPHandle> m_udp;
    SockAddr m_LocalAddr;

   public:
    explicit UDPReader(
        std::weak_ptr<Server> dns, const EventLoop_ptr& loop, llarp::SockAddr bindaddr)
        : m_DNS{std::move(dns)}, m_Loop{loop}
    {
      m_udp = loop->make_udp();
      m_udp->listen(bindaddr);
      if (auto maybe_addr = BoundOn())
      {
        m_LocalAddr = *maybe_addr;
      }
      else
        throw std::runtime_error{"cannot find which address our dns socket is bound on"};
    }

    runtime::Task<void>
    Start()
    {
      auto self = shared_from_this();
      auto udp = m_udp;
      while (udp)
      {
        auto batch = co_await udp->recv();
        if (batch.empty())
          co_return;
        for (auto& [src, buf] : batch)
        {
          if (src == m_LocalAddr)
            continue;
          auto dns = m_DNS.lock();
          if (not dns)
            co_return;
          if (not co_await dns->MaybeHandlePacket(self, m_LocalAddr, src, buf))
          {
            log::warning(logcat, "did not handle dns packet from {} to {}", src, m_LocalAddr);
          }
        }
        if (not m_Loop->running())
          co_return;
        co_await m_Loop->schedule();
      }
    }

    std::optional<SockAddr>
    BoundOn() const override
    {
      return m_udp->LocalAddr();
    }

    bool
    WouldLoop(const SockAddr& to, const SockAddr&) const override
    {
      return to != m_LocalAddr;
    }

    runtime::Task<void>
    SendTo(const SockAddr& to, const SockAddr&, std::span<const byte_t> buf) const override
    {
      co_await m_udp->send(to, buf);
    }

    void
    Stop() override
    {
      m_udp->close();
    }
  };
}  // namespace llarp::dns

namespace llarp::dns::forwarder
{
  class Resolver;

  class Query : public QueryJob_Base, public std::enable_shared_from_this<Query>
  {
    std::shared_ptr<PacketSource_Base> src;
    SockAddr resolverAddr;
    SockAddr askerAddr;

   public:
    explicit Query(
        std::weak_ptr<Resolver> parent_,
        Message query,
        std::shared_ptr<PacketSource_Base> pktsrc,
        SockAddr toaddr,
        SockAddr fromaddr)
        : QueryJob_Base{std::move(query)}
        , src{std::move(pktsrc)}
        , resolverAddr{std::move(toaddr)}
        , askerAddr{std::move(fromaddr)}
        , parent{parent_}
    {}
    std::weak_ptr<Resolver> parent;

    runtime::Task<void>
    SendReply(std::span<const byte_t> replyBuf) override;
  };

  /// Resolver_Base that forwards DNS queries to upstream servers via UDP and TCP
  class Resolver final : public Resolver_Base, public std::enable_shared_from_this<Resolver>
  {
    std::weak_ptr<EventLoop> m_Loop;
    std::shared_ptr<llarp::UDPHandle> m_upstream_udp4;
    std::shared_ptr<llarp::UDPHandle> m_upstream_udp6;
    size_t m_next_upstream{0};

    // Pending queries keyed by DNS message ID
    struct PendingQuery
    {
      std::shared_ptr<Query> query;
      SockAddr upstream;
      llarp::OwnedBuffer raw_query;
      std::weak_ptr<TCPConnection> tcp_conn{};
      bool tcp_inflight{false};
    };
    std::unordered_map<uint16_t, PendingQuery> m_Pending;

    runtime::Actor& m_Actor;

    llarp::DnsConfig m_conf;
    std::optional<SockAddr> m_LocalAddr;
    uint16_t m_next_msg_id{0};
    bool m_up{false};

    static runtime::Task<void>
    CloseTCPAfterTimeout(
        EventLoop_ptr loop,
        runtime::Actor& act,
        std::weak_ptr<TCPConnection> weak_conn,
        std::shared_ptr<std::atomic<bool>> done)
    {
      co_await loop->sleep(5s, act);
      if (not act.on_actor())
        co_return;
      if (done->load(std::memory_order_acquire))
        co_return;
      if (auto c = weak_conn.lock())
      {
        co_await loop->schedule();
        co_await c->Close();
      }
    }

    static runtime::Task<void>
    CloseTCPConnection(EventLoop_ptr ev, std::shared_ptr<TCPConnection> conn)
    {
      co_await ev->schedule();
      co_await conn->Close();
    }

    static runtime::Task<void>
    ExpirePendingQuery(
        EventLoop_ptr ev,
        runtime::Actor& actor,
        std::weak_ptr<Resolver> wself,
        std::weak_ptr<Query> wquery,
        uint16_t id)
    {
      co_await ev->sleep(std::chrono::seconds{10}, actor);
      if (not actor.on_actor())
        co_return;
      if (auto self = wself.lock())
      {
        auto it = self->m_Pending.find(id);
        if (it != self->m_Pending.end() and it->second.query == wquery.lock())
        {
          log::debug(logcat, "dns query id {:#06x} timed out waiting for upstream reply", id);
          auto timed_out = std::move(it->second.query);
          self->m_Pending.erase(it);
          co_await timed_out->Cancel();
        }
      }
    }

    runtime::Task<void>
    StartTCPFallback(
        uint16_t id, std::weak_ptr<Query> wquery, SockAddr dst, std::vector<byte_t> qbytes)
    {
      auto ev = m_Loop.lock();
      if (not ev)
        co_return;

      auto& actor = m_Actor;
      auto wself = weak_from_this();

      auto fail_query = [&](std::string_view reason) -> runtime::Task<void> {
        auto self = wself.lock();
        if (not self)
          co_return;
        auto it = self->m_Pending.find(id);
        if (it == self->m_Pending.end() or it->second.query != wquery.lock())
          co_return;
        log::warning(logcat, "dns tcp fallback for id {:#06x} to {} failed: {}", id, dst, reason);
        auto failed = std::move(it->second.query);
        self->m_Pending.erase(it);
        co_await failed->Cancel();
      };

      if (qbytes.size() > 0xffff)
      {
        co_await actor.invoke([&fail_query]() -> runtime::Task<void> {
          co_await fail_query("query too large for dns tcp framing");
        });
        co_return;
      }

      std::vector<byte_t> framed(qbytes.size() + 2);
      framed[0] = static_cast<byte_t>((qbytes.size() >> 8U) & 0xffU);
      framed[1] = static_cast<byte_t>(qbytes.size() & 0xffU);
      std::ranges::copy(qbytes, framed.data() + 2);

      co_await ev->schedule();

      auto [conn, ec] = co_await ev->connection_pool().Connect(dst);
      if (ec or not conn)
      {
        if (conn)
          co_await conn->Close();
        co_await actor.invoke([&fail_query, &ec]() -> runtime::Task<void> {
          co_await fail_query(fmt::format("connect() failed: {}", ec.message()));
        });
        co_return;
      }

      {
        bool still_pending = false;
        co_await actor.invoke([&wself, &id, &wquery, &conn, &still_pending]() {
          auto self = wself.lock();
          if (self)
          {
            auto it = self->m_Pending.find(id);
            if (it != self->m_Pending.end() and it->second.query == wquery.lock())
            {
              it->second.tcp_conn = conn;
              still_pending = true;
            }
          }
        });
        co_await ev->schedule();
        if (not still_pending)
        {
          co_await conn->Close();
          co_return;
        }
      }

      auto finished = std::make_shared<std::atomic<bool>>(false);
      ev->spawn(CloseTCPAfterTimeout(ev, actor, conn, finished));

      std::vector<byte_t> response;
      std::string error;

      if (not conn->Start())
      {
        error = "TCPConnection::Start() failed";
      }
      else if (auto send_ec = co_await conn->Send(framed); send_ec)
      {
        error = fmt::format("send() failed: {}", send_ec.message());
      }
      else
      {
        auto stream = conn->RecvAll();
        std::vector<byte_t> buf;
        std::optional<size_t> expected_len;
        while (auto chunk = co_await stream.next())
        {
          auto& [data, recv_ec] = *chunk;
          if (recv_ec)
          {
            error = fmt::format("recv() failed: {}", recv_ec.message());
            break;
          }
          if (not data or data->sz == 0)
            continue;
          const auto* raw = data->buf.get();
          buf.insert(buf.end(), raw, raw + data->sz);
          if (not expected_len and buf.size() >= 2)
            expected_len = (static_cast<size_t>(buf[0]) << 8U) | static_cast<size_t>(buf[1]);
          if (expected_len and buf.size() >= 2 + *expected_len)
          {
            response.assign(
                buf.begin() + 2, buf.begin() + 2 + static_cast<std::ptrdiff_t>(*expected_len));
            break;
          }
        }
        if (error.empty() and (not expected_len or response.size() < *expected_len))
          error = "connection closed before full dns tcp response received";
      }

      finished->store(true, std::memory_order_release);
      co_await conn->Close();
      co_await actor.invoke(
          [&error, &fail_query, &wself, &id, &wquery, &response, &dst]() -> runtime::Task<void> {
            if (not error.empty())
            {
              co_await fail_query(error);
              co_return;
            }

            auto self = wself.lock();
            if (not self)
              co_return;

            auto it = self->m_Pending.find(id);
            if (it == self->m_Pending.end() or it->second.query != wquery.lock())
              co_return;

            if (response.size() < MessageHeader::Size)
            {
              log::warning(
                  logcat,
                  "dns tcp fallback for id {:#06x} from {} returned truncated response",
                  id,
                  dst);
              auto failed = std::move(it->second.query);
              self->m_Pending.erase(it);
              co_await failed->Cancel();
              co_return;
            }

            co_await self->ProcessUpstreamResponse(dst, response, true, id);
          });
    }

    runtime::Task<void>
    ProcessUpstreamResponse(
        SockAddr from,
        std::span<byte_t> buf,
        bool from_tcp = false,
        std::optional<uint16_t> expected_id = std::nullopt)
    {
      co_await m_Actor.invoke(
          [this, &buf, &from, &expected_id, &from_tcp]() -> runtime::Task<void> {
            if (buf.size() < MessageHeader::Size)
            {
              log::warning(logcat, "got truncated dns response from upstream {}", from);
              co_return;
            }

            // Read the DNS message ID from the response
            std::span<byte_t> hdr_buf{buf};
            MessageHeader hdr;
            if (not hdr.Decode(hdr_buf))
            {
              log::warning(logcat, "got malformed dns response from upstream {}", from);
              co_return;
            }

            if (expected_id and hdr.id != *expected_id)
            {
              log::warning(
                  logcat,
                  "got dns tcp response from {} with mismatched id {:#06x} (expected {:#06x}), "
                  "ignoring",
                  from,
                  hdr.id,
                  *expected_id);
              co_return;
            }

            auto it = m_Pending.find(hdr.id);
            if (it == m_Pending.end())
            {
              log::trace(
                  logcat,
                  "got dns response from {} with unknown id {:#06x}, ignoring",
                  from,
                  hdr.id);
              co_return;
            }

            if (from != it->second.upstream)
            {
              log::warning(
                  logcat,
                  "got dns response for id {:#06x} from unexpected upstream {} (expected {}), "
                  "ignoring",
                  hdr.id,
                  from,
                  it->second.upstream);
              co_return;
            }

            if (not from_tcp and (hdr.fields & flags_TC))
            {
              if (not it->second.tcp_inflight)
              {
                it->second.tcp_inflight = true;
                log::debug(
                    logcat,
                    "dns response for id {:#06x} from {} is truncated; retrying via tcp",
                    hdr.id,
                    from);
                std::vector<byte_t> query_bytes(it->second.raw_query.sz);
                std::ranges::copy(
                    std::span{it->second.raw_query.buf.get(), it->second.raw_query.sz},
                    query_bytes.data());
                m_Actor.dispatch([self = shared_from_this(),
                                  id = hdr.id,
                                  q = std::weak_ptr<Query>{it->second.query},
                                  dst = it->second.upstream,
                                  qbytes = std::move(query_bytes)]() mutable {
                  return self->StartTCPFallback(
                      id, std::move(q), std::move(dst), std::move(qbytes));
                });
              }
              co_return;
            }

            auto pending = std::move(it->second);
            m_Pending.erase(it);

            log::trace(logcat, "got dns response from upstream {}, forwarding to userland", from);

            // Rewrite the response ID to match the original query ID
            uint16_t orig_id = pending.query->Underlying().hdr_id;
            if (hdr.id != orig_id)
            {
              auto rewrite_buf = buf;
              MessageHeader rewrite_hdr;
              rewrite_hdr.Decode(rewrite_buf);
              rewrite_hdr.id = orig_id;
              rewrite_buf = buf;
              rewrite_hdr.Encode(rewrite_buf);
            }

            co_await pending.query->SendReply(buf);
          });
    }

    runtime::Task<void>
    OnUpstreamResponse(SockAddr from, std::span<byte_t> buf)
    {
      co_await ProcessUpstreamResponse(std::move(from), buf);
    }

   public:
    explicit Resolver(const EventLoop_ptr& loop, runtime::Actor& logicActor, llarp::DnsConfig conf)
        : m_Loop{loop}, m_Actor{logicActor}, m_conf{std::move(conf)}
    {}

    ~Resolver() override
    {
      Down();
    }

    std::string_view
    ResolverName() const override
    {
      return "forwarder";
    }

    std::optional<SockAddr>
    GetLocalAddr() const override
    {
      return m_LocalAddr;
    }

    void
    RemovePending(const std::shared_ptr<Query>& query)
    {
      for (auto it = m_Pending.begin(); it != m_Pending.end();)
      {
        if (it->second.query == query)
          it = m_Pending.erase(it);
        else
          ++it;
      }
    }

    runtime::Task<void>
    RunUpstreamRecvLoop(std::shared_ptr<llarp::UDPHandle> udp)
    {
      auto weak = weak_from_this();
      while (udp)
      {
        auto batch = co_await udp->recv();
        if (batch.empty())
          co_return;
        auto self = weak.lock();
        if (not self)
          co_return;
        for (auto& [src, buf] : batch)
          co_await self->OnUpstreamResponse(std::move(src), buf);
        auto loop = self->m_Loop.lock();
        if (not loop or not loop->running())
          co_return;
        co_await loop->schedule();
      }
    }

    void
    Up()
    {
      if (m_up)
        throw std::logic_error{"Internal error: attempt to Up() dns server multiple times"};

      if (auto loop = m_Loop.lock())
      {
        bool need_v4 = false;
        bool need_v6 = false;
        for (const auto& upstream : m_conf.m_upstreamDNS)
        {
          if (upstream.isIPv6())
            need_v6 = true;
          else
            need_v4 = true;
        }
        if (not need_v4 and not need_v6)
          need_v4 = true;

        auto open_socket = [&](bool is_v6) -> std::shared_ptr<llarp::UDPHandle> {
          auto udp = loop->make_udp();
          const SockAddr bind_addr = is_v6 ? SockAddr{in6addr_any} : SockAddr{"0.0.0.0:0"};
          if (not udp->listen(bind_addr))
          {
            log::warning(
                logcat, "dns forwarder failed to bind {} upstream socket", is_v6 ? "IPv6" : "IPv4");
            return nullptr;
          }
          loop->spawn(RunUpstreamRecvLoop(udp));
          if (auto addr = udp->LocalAddr())
            log::info(logcat, "dns forwarder sending queries from {}", *addr);
          else
            log::warning(logcat, "dns forwarder could not determine local address");
          return udp;
        };

        if (need_v4)
          m_upstream_udp4 = open_socket(false);
        if (need_v6)
          m_upstream_udp6 = open_socket(true);

        if (m_conf.m_upstreamDNS.empty() or m_conf.m_upstreamDNS.front().isIPv4())
          m_LocalAddr = m_upstream_udp4
              ? m_upstream_udp4->LocalAddr()
              : (m_upstream_udp6 ? m_upstream_udp6->LocalAddr() : std::nullopt);
        else
          m_LocalAddr = m_upstream_udp6
              ? m_upstream_udp6->LocalAddr()
              : (m_upstream_udp4 ? m_upstream_udp4->LocalAddr() : std::nullopt);
      }

      m_up = true;
    }

    void
    DownOnActor()
    {
      m_up = false;
      if (m_upstream_udp4)
      {
        m_upstream_udp4->close();
        m_upstream_udp4.reset();
      }
      if (m_upstream_udp6)
      {
        m_upstream_udp6->close();
        m_upstream_udp6.reset();
      }

      if (not m_Pending.empty())
      {
        log::debug(logcat, "cancelling {} pending queries", m_Pending.size());
        auto loop = m_Loop.lock();
        auto copy = std::move(m_Pending);
        for (auto& [id, pending] : copy)
        {
          if (auto c = pending.tcp_conn.lock(); c and loop)
          {
            loop->spawn(CloseTCPConnection(loop, std::move(c)));
          }
          if (m_Actor.running())
          {
            try
            {
              m_Actor.dispatch([q = std::move(pending.query)]() mutable -> runtime::Task<void> {
                co_await q->Cancel();
              });
            }
            catch (const runtime::ActorNotRunning&)
            {
              break;
            }
          }
        }
      }
    }

    void
    Down() override
    {
      if (m_Actor.on_actor() or not m_Actor.running())
      {
        DownOnActor();
        return;
      }
      auto ftr = std::make_shared<runtime::CompletionFuture>();
      try
      {
        m_Actor.dispatch([this, prom = runtime::CompletionPromise{ftr}]() mutable {
          DownOnActor();
          prom.finish(true);
        });
      }
      catch (const runtime::ActorNotRunning&)
      {
        DownOnActor();
        return;
      }
      if (not ftr->wait())
        DownOnActor();
    }

    int
    Rank() const override
    {
      return 10;
    }

    void
    ResetResolver(std::optional<std::vector<SockAddr>> replace_upstream) override
    {
      Down();
      if (replace_upstream)
        m_conf.m_upstreamDNS = std::move(*replace_upstream);
      m_next_upstream = 0;
      Up();
    }

    runtime::Task<bool>
    MaybeHookDNS(
        std::shared_ptr<PacketSource_Base> source,
        const Message& query,
        const SockAddr& to,
        const SockAddr& from) override
    {
      co_return co_await m_Actor.invoke(
          [this, &query, &source, &to, &from]() -> runtime::Task<bool> {
            auto tmp = std::make_shared<Query>(weak_from_this(), query, source, to, from);

            if (query.questions.empty())
            {
              log::info(
                  logcat,
                  "dns from {} to {} has empty query questions, sending failure reply",
                  from,
                  to);
              co_await tmp->Cancel();
              co_return true;
            }

            for (const auto& q : query.questions)
            {
              if (q.HasTLD(".loki") or q.HasTLD(".snode"))
              {
                log::warning(
                    logcat,
                    "dns from {} to {} is for .loki or .snode but got to the forwarder resolver, "
                    "sending failure reply",
                    from,
                    to);
                co_await tmp->Cancel();
                co_return true;
              }
            }

            if (not m_up or (not m_upstream_udp4 and not m_upstream_udp6)
                or m_conf.m_upstreamDNS.empty())
            {
              log::debug(
                  logcat,
                  "dns from {} to {} got to the forwarder resolver, but it isn't set up, "
                  "sending failure reply",
                  from,
                  to);
              co_await tmp->Cancel();
              co_return true;
            }

            // Pick the next upstream server (round-robin)
            const auto upstream =
                m_conf.m_upstreamDNS[m_next_upstream % m_conf.m_upstreamDNS.size()];
            m_next_upstream++;

            auto udp = upstream.isIPv6() ? m_upstream_udp6 : m_upstream_udp4;
            if (not udp)
            {
              log::warning(
                  logcat,
                  "no {} upstream socket available for dns upstream {}, sending failure reply",
                  upstream.isIPv6() ? "IPv6" : "IPv4",
                  upstream);
              co_await tmp->Cancel();
              co_return true;
            }

            // Build raw DNS query packet
            std::optional<OwnedBuffer> raw_opt;
            try
            {
              raw_opt.emplace(query.ToBuffer());
            }
            catch (const std::exception& e)
            {
              log::warning(logcat, "failed to encode dns query for forwarding: {}", e.what());
            }
            if (not raw_opt)
            {
              co_await tmp->Cancel();
              co_return true;
            }
            auto& raw = *raw_opt;

            // Reserve a unique upstream DNS message ID and rewrite if needed
            uint16_t msg_id = query.hdr_id;
            if (m_Pending.count(msg_id))
            {
              bool found = false;
              for (size_t i = 0; i < 65536; ++i)
              {
                const auto candidate = static_cast<uint16_t>(m_next_msg_id++);
                if (not m_Pending.count(candidate))
                {
                  msg_id = candidate;
                  found = true;
                  break;
                }
              }

              if (not found)
              {
                log::warning(logcat, "dns pending table is full, sending failure reply");
                co_await tmp->Cancel();
                co_return true;
              }

              auto rewrite_storage = std::span<byte_t>{raw};
              auto rewrite_buf = rewrite_storage;
              MessageHeader rewrite_hdr;
              if (not rewrite_hdr.Decode(rewrite_buf))
              {
                log::warning(logcat, "failed to decode dns query header for id rewrite");
                co_await tmp->Cancel();
                co_return true;
              }

              rewrite_hdr.id = msg_id;
              rewrite_buf = rewrite_storage;
              if (not rewrite_hdr.Encode(rewrite_buf))
              {
                log::warning(logcat, "failed to encode dns query header for id rewrite");
                co_await tmp->Cancel();
                co_return true;
              }
            }

            log::trace(logcat, "dns from {} to {} forwarding to upstream {}", from, to, upstream);

            // Track the pending query before sending so an immediate response can match it
            auto raw_copy = OwnedBuffer::copy_from(raw);
            m_Pending.emplace(
                msg_id,
                PendingQuery{.query = tmp, .upstream = upstream, .raw_query = std::move(raw_copy)});

            // Send the raw query to the upstream DNS server
            if (not co_await udp->send(upstream, raw))
            {
              co_await m_Actor.invoke([this, &upstream, &msg_id, &tmp]() -> runtime::Task<void> {
                log::warning(logcat, "failed to send dns query to upstream {}", upstream);
                auto it = m_Pending.find(msg_id);
                if (it != m_Pending.end() and it->second.query == tmp)
                {
                  auto failed = std::move(it->second.query);
                  m_Pending.erase(it);
                  co_await failed->Cancel();
                }
              });
              co_return true;
            }

            if (auto loop = m_Loop.lock())
            {
              loop->spawn(ExpirePendingQuery(loop, m_Actor, weak_from_this(), tmp, msg_id));
            }

            co_return true;
          });
    }
  };

  runtime::Task<void>
  Query::SendReply(std::span<const byte_t> replyBuf)
  {
    if (m_Done.test_and_set())
      co_return;
    auto self = shared_from_this();
    auto parent_ptr = parent.lock();
    if (parent_ptr)
    {
      log::trace(
          logcat,
          "forwarding dns response from upstream to userland (resolverAddr: {}, "
          "askerAddr: {})",
          resolverAddr,
          askerAddr);
      parent_ptr->RemovePending(self);
      co_await src->SendTo(askerAddr, resolverAddr, replyBuf);
    }
    else
      log::error(logcat, "no parent");
  }
}  // namespace llarp::dns::forwarder

namespace llarp::dns
{
  Server::Server(
      EventLoop_ptr loop, runtime::Actor& logicActor, llarp::DnsConfig conf, unsigned int netif)
      : m_Loop{std::move(loop)}
      , m_LogicActor{logicActor}
      , m_Config{std::move(conf)}
      , m_Platform{CreatePlatform()}
      , m_NetIfIndex{std::move(netif)}
  {}

  std::vector<std::weak_ptr<Resolver_Base>>
  Server::GetAllResolvers() const
  {
    return {m_Resolvers.begin(), m_Resolvers.end()};
  }

  void
  Server::Start()
  {
    // set up udp sockets
    for (const auto& addr : m_Config.m_bind)
    {
      if (auto ptr = MakePacketSourceOn(addr, m_Config))
        AddPacketSource(std::move(ptr));
    }

    // add default resolver as needed
    if (auto ptr = MakeDefaultResolver())
      AddResolver(ptr);
  }

  std::shared_ptr<I_Platform>
  Server::CreatePlatform() const
  {
    auto plat = std::make_shared<Multi_Platform>();
    if constexpr (llarp::platform::has_systemd)
    {
      plat->add_impl(std::make_unique<SD_Platform_t>());
      plat->add_impl(std::make_unique<NM_Platform_t>());
    }
    if constexpr (llarp::platform::is_apple)
      plat->add_impl(std::make_unique<Apple_Platform_t>());
    return plat;
  }

  std::shared_ptr<PacketSource_Base>
  Server::MakePacketSourceOn(const llarp::SockAddr& addr, const llarp::DnsConfig&)
  {
    auto reader = std::make_shared<UDPReader>(weak_from_this(), m_Loop, addr);
    m_Loop->spawn(reader->Start());
    return reader;
  }

  std::shared_ptr<Resolver_Base>
  Server::MakeDefaultResolver()
  {
    if (m_Config.m_upstreamDNS.empty())
    {
      log::info(
          logcat,
          "explicitly no upstream dns providers specified, we will not resolve anything but .loki "
          "and .snode");
      return nullptr;
    }

    auto resolver = std::make_shared<forwarder::Resolver>(m_Loop, m_LogicActor, m_Config);
    resolver->Up();
    return resolver;
  }

  std::vector<SockAddr>
  Server::BoundPacketSourceAddrs() const
  {
    std::vector<SockAddr> addrs;
    for (const auto& src : m_PacketSources)
    {
      if (auto ptr = src.lock())
        if (auto maybe_addr = ptr->BoundOn())
          addrs.emplace_back(*maybe_addr);
    }
    return addrs;
  }

  std::optional<SockAddr>
  Server::FirstBoundPacketSourceAddr() const
  {
    for (const auto& src : m_PacketSources)
    {
      if (auto ptr = src.lock())
        if (auto bound = ptr->BoundOn())
          return bound;
    }
    return std::nullopt;
  }

  void
  Server::AddResolver(std::weak_ptr<Resolver_Base> resolver)
  {
    m_Resolvers.insert(resolver);
  }

  void
  Server::AddResolver(std::shared_ptr<Resolver_Base> resolver)
  {
    m_OwnedResolvers.insert(resolver);
    AddResolver(std::weak_ptr<Resolver_Base>{resolver});
  }

  void
  Server::AddPacketSource(std::weak_ptr<PacketSource_Base> pkt)
  {
    m_PacketSources.push_back(pkt);
  }

  void
  Server::AddPacketSource(std::shared_ptr<PacketSource_Base> pkt)
  {
    AddPacketSource(std::weak_ptr<PacketSource_Base>{pkt});
    m_OwnedPacketSources.push_back(std::move(pkt));
  }

  void
  Server::Stop()
  {
    for (const auto& src : m_PacketSources)
    {
      if (auto ptr = src.lock())
        ptr->Stop();
    }
    m_OwnedPacketSources.clear();
    for (const auto& resolver : m_Resolvers)
    {
      if (auto ptr = resolver.lock())
        ptr->Down();
    }
  }

  void
  Server::Reset()
  {
    for (const auto& resolver : m_Resolvers)
    {
      if (auto ptr = resolver.lock())
        ptr->ResetResolver();
    }
  }

  void
  Server::SetDNSMode(bool all_queries)
  {
    if (auto maybe_addr = FirstBoundPacketSourceAddr())
      m_Platform->set_resolver(m_NetIfIndex, *maybe_addr, all_queries);
  }

  runtime::Task<bool>
  Server::MaybeHandlePacket(
      std::shared_ptr<PacketSource_Base> ptr,
      const SockAddr& to,
      const SockAddr& from,
      std::span<const byte_t> buf)
  {
    // dont process to prevent feedback loop
    if (ptr->WouldLoop(to, from))
    {
      log::warning(logcat, "preventing dns packet replay to={} from={}", to, from);
      co_return false;
    }

    auto maybe = MaybeParseDNSMessage(buf);
    if (not maybe)
    {
      log::warning(logcat, "invalid dns message format from {} to dns listener on {}", from, to);
      co_return false;
    }

    auto& msg = *maybe;
    // we don't provide a DoH resolver because it requires verified TLS
    // TLS needs X509/ASN.1-DER and opting into the Root CA Cabal
    // thankfully mozilla added a backdoor that allows ISPs to turn it off
    // so we disable DoH for firefox using mozilla's ISP backdoor
    // see: https://github.com/oxen-io/lokinet/issues/832
    for (const auto& q : msg.questions)
    {
      // is this firefox looking for their backdoor record?
      if (q.IsName("use-application-dns.net"))
      {
        // yea it is, let's turn off DoH because god is dead.
        msg.AddNXReply();
        // press F to pay respects and send it back where it came from
        auto reply = msg.ToBuffer();
        co_await ptr->SendTo(from, to, reply);
        co_return true;
      }
    }

    for (const auto& resolver : m_Resolvers)
    {
      if (auto res_ptr = resolver.lock())
      {
        log::trace(
            logcat, "check resolver {} for dns from {} to {}", res_ptr->ResolverName(), from, to);
        if (co_await res_ptr->MaybeHookDNS(ptr, msg, to, from))
        {
          log::trace(
              logcat, "resolver {} handling dns from {} to {}", res_ptr->ResolverName(), from, to);
          co_return true;
        }
      }
    }
    co_return false;
  }

  QueryJob_Base::QueryJob_Base(Message query) : m_Query{std::move(query)}
  {}

  PacketSource_Wrapper::PacketSource_Wrapper(
      std::weak_ptr<PacketSource_Base> wrapped, std::shared_ptr<vpn::IPacketSink> sink)
      : m_Wrapped{std::move(wrapped)}, m_Sink{std::move(sink)}
  {}

  QueryJob::QueryJob(
      std::shared_ptr<PacketSource_Base> source,
      const Message& query,
      const SockAddr& to_,
      const SockAddr& from_)
      : QueryJob_Base{query}, src{source}, resolver{to_}, asker{from_}
  {}

  void Resolver_Base::ResetResolver([[maybe_unused]] std::optional<std::vector<SockAddr>>)
  {}

  void
  Resolver_Base::Down()
  {}

}  // namespace llarp::dns
