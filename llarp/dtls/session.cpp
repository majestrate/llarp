#include <llarp/util/alloc.h>
#include "session.hpp"
#include "linklayer.hpp"

#include <llarp/util/logging.hpp>

#include <openssl/err.h>

#include <array>
#include <utility>

namespace llarp::dtls
{
  static auto logcat = log::Cat("dtls-session");

  static void
  init_openssl_once()
  {
    static const auto initialized = [] {
      SSL_library_init();
      SSL_load_error_strings();
      OpenSSL_add_ssl_algorithms();
      return true;
    }();
    (void)initialized;
  }

  void
  BIO_Deleter::Delete(BIO* b)
  {
    if (b)
      BIO_free(b);
  }

  void
  SSL_CTX_Deleter::Delete(SSL_CTX* ctx)
  {
    if (ctx)
      SSL_CTX_free(ctx);
  }

  void
  SSL_Deleter::Delete(SSL* ssl)
  {
    if (ssl)
      SSL_free(ssl);
  }

  Session::Session(LinkLayer* parent, const RouterContact& rc, const AddressInfo& ai)
      : m_Parent(parent), m_Inbound(false), m_RemoteAddr(ai), m_RemoteRC(rc)
  {
    m_CreatedAt = m_Parent->Now();
    m_LastRX = m_CreatedAt;
    m_LastTX = m_CreatedAt;
    if (not InitTLS())
      throw std::runtime_error{"failed to initialize dtls outbound session"};
  }

  Session::Session(LinkLayer* parent, const SockAddr& from)
      : m_Parent(parent), m_Inbound(true), m_RemoteAddr(from)
  {
    m_CreatedAt = m_Parent->Now();
    m_LastRX = m_CreatedAt;
    m_LastTX = m_CreatedAt;
    if (not InitTLS())
      throw std::runtime_error{"failed to initialize dtls inbound session"};
  }

  Session::~Session()
  {
    auto pending = std::exchange(m_SendQueue, {});
    for (auto& item : pending)
    {
      if (item.waiter)
        item.waiter->Resolve(DeliveryStatus::eDeliveryDropped);
    }
  }

  bool
  Session::InitTLS()
  {
    init_openssl_once();

    const SSL_METHOD* method = m_Inbound ? DTLS_server_method() : DTLS_client_method();
    m_CTX.reset(SSL_CTX_new(method));
    if (m_CTX == nullptr)
      return false;

    SSL_CTX_set_min_proto_version(m_CTX.get(), DTLS1_2_VERSION);
    SSL_CTX_set_cipher_list(m_CTX.get(), "DEFAULT");

    m_SSL.reset(SSL_new(m_CTX.get()));
    if (m_SSL == nullptr)
      return false;

    BIO_ptr read_bio{BIO_new(BIO_s_mem())};
    BIO_ptr write_bio{BIO_new(BIO_s_mem())};
    if (read_bio == nullptr or write_bio == nullptr)
      return false;

    m_ReadBIO = read_bio.get();
    m_WriteBIO = write_bio.get();
    SSL_set_bio(m_SSL.get(), read_bio.release(), write_bio.release());
    if (m_Inbound)
      SSL_set_accept_state(m_SSL.get());
    else
      SSL_set_connect_state(m_SSL.get());

    return true;
  }

  ILinkLayer*
  Session::GetLinkLayer() const
  {
    return m_Parent;
  }

  runtime::Task<bool>
  Session::FlushCiphertext()
  {
    if (not m_SSL)
      co_return false;

    std::array<byte_t, 4096> buf{};
    while (BIO_ctrl_pending(m_WriteBIO) > 0)
    {
      const auto n = BIO_read(m_WriteBIO, buf.data(), buf.size());
      if (n <= 0)
        break;
      std::span<byte_t> pkt{buf.data(), static_cast<size_t>(n)};
      co_await m_Parent->SendTo_LL(m_RemoteAddr, pkt);
      if (not co_await m_Parent->actor().schedule())
        co_return false;
      m_LastTX = m_Parent->Now();
      m_Stats.totalPacketsRX++;
    }
    co_return true;
  }

  runtime::Task<bool>
  Session::PumpHandshake()
  {
    if (m_Closed)
      co_return false;

    if (m_Established)
      co_return true;

    const auto rc = SSL_do_handshake(m_SSL.get());
    if (rc == 1)
    {
      m_Established = true;
      if (not m_Inbound and not m_RemoteRC.pubkey.IsZero())
        co_await m_Parent->MapAddr(m_RemoteRC.pubkey, this);
      co_await m_Parent->Events().OnSessionEstablished(shared_from_this(), m_Inbound);
      if (not co_await m_Parent->actor().schedule())
        co_return false;
      co_return co_await FlushCiphertext();
    }

    const auto err = SSL_get_error(m_SSL.get(), rc);
    co_await FlushCiphertext();
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
      co_return true;

    log::warning(logcat, "dtls handshake failed with error {}", err);
    co_await Close();
    co_return false;
  }

  runtime::Task<void>
  Session::DeliverMessage(ILinkSession::Message_t data)
  {
    auto self = shared_from_this();
    co_await m_Parent->Events().HandleLinkMessage(self, data);
  }

  runtime::Task<bool>
  Session::DrainApplicationData()
  {
    if (not m_Established or m_Closed)
      co_return false;

    std::array<byte_t, 4096> plain{};
    while (true)
    {
      const auto n = SSL_read(m_SSL.get(), plain.data(), plain.size());
      if (n > 0)
      {
        const std::span<byte_t> buf{plain.data(), static_cast<size_t>(n)};
        m_LastRX = m_Parent->Now();
        m_Stats.totalPacketsRX++;
        co_await DeliverMessage(ILinkSession::Message_t(buf.begin(), buf.end()));
        if (not co_await m_Parent->actor().schedule())
          co_return false;
        continue;
      }

      const auto err = SSL_get_error(m_SSL.get(), n);
      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        co_return true;

      if (err == SSL_ERROR_ZERO_RETURN)
      {
        co_await Close();
        co_return false;
      }

      log::warning(logcat, "dtls read failed with error {}", err);
      co_await Close();
      co_return false;
    }
  }

  runtime::Task<bool>
  Session::SendAppData(const Message_t& msg, DeliveryWaiter* waiter, uint16_t)
  {
    if (m_Closed)
    {
      if (waiter)
        waiter->Resolve(DeliveryStatus::eDeliveryDropped);
      co_return false;
    }

    const auto rc = SSL_write(m_SSL.get(), msg.data(), msg.size());
    co_await FlushCiphertext();
    if (rc > 0)
    {
      m_Stats.totalAckedTX++;
      if (waiter)
        waiter->Resolve(DeliveryStatus::eDeliverySuccess);
      co_return true;
    }

    const auto err = SSL_get_error(m_SSL.get(), rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
    {
      if (m_SendQueue.size() >= MaxSendQueueSize)
      {
        if (waiter)
          waiter->Resolve(DeliveryStatus::eDeliveryDropped);
        co_return false;
      }
      m_SendQueue.emplace_back(PendingSend{msg, waiter, 0});
      co_return true;
    }

    if (waiter)
      waiter->Resolve(DeliveryStatus::eDeliveryDropped);
    co_await Close();
    co_return false;
  }

  runtime::Task<ILinkSession::DeliveryStatus>
  Session::SendMessageBuffer(Message_t msg, uint16_t priority)
  {
    if (m_Closed)
      co_return DeliveryStatus::eDeliveryDropped;

    if (m_Established)
    {
      const auto rc = SSL_write(m_SSL.get(), msg.data(), msg.size());
      co_await FlushCiphertext();
      if (rc > 0)
      {
        m_Stats.totalAckedTX++;
        co_return DeliveryStatus::eDeliverySuccess;
      }
      const auto err = SSL_get_error(m_SSL.get(), rc);
      if (err != SSL_ERROR_WANT_READ and err != SSL_ERROR_WANT_WRITE)
      {
        co_await Close();
        co_return DeliveryStatus::eDeliveryDropped;
      }
    }

    if (m_SendQueue.size() >= MaxSendQueueSize)
      co_return DeliveryStatus::eDeliveryDropped;

    struct QueueAwaiter
    {
      Session* session;
      Message_t msg;
      uint16_t priority;
      DeliveryWaiter waiter{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        session->m_SendQueue.emplace_back(PendingSend{std::move(msg), &waiter, priority});
      }

      DeliveryStatus
      await_resume() const noexcept
      {
        return waiter.status;
      }
    };

    auto self = shared_from_this();
    co_return co_await QueueAwaiter{this, std::move(msg), priority};
  }

  runtime::Task<void>
  Session::Start()
  {
    if (m_Started)
      co_return;
    m_Started = true;
    co_await PumpHandshake();
  }

  runtime::Task<void>
  Session::Close()
  {
    if (m_Closed)
      co_return;
    m_Closed = true;
    auto pending = std::exchange(m_SendQueue, {});
    for (auto& item : pending)
    {
      if (item.waiter)
        item.waiter->Resolve(DeliveryStatus::eDeliveryDropped);
    }
    SSL_shutdown(m_SSL.get());
  }

  runtime::Task<bool>
  Session::Recv_LL(Packet_t pkt)
  {
    if (m_Closed)
      co_return false;

    const auto written = BIO_write(m_ReadBIO, pkt.data(), pkt.size());
    if (written <= 0)
      co_return false;

    m_LastRX = m_Parent->Now();

    if (not co_await PumpHandshake())
      co_return false;

    if (not co_await DrainApplicationData())
      co_return false;

    co_return co_await FlushCiphertext();
  }

  runtime::Task<void>
  Session::Pump()
  {
    if (m_Closed)
      co_return;

    if (not co_await PumpHandshake())
      co_return;

    if (not m_Established)
      co_return;

    while (not m_SendQueue.empty())
    {
      auto pending = std::move(m_SendQueue.front());
      m_SendQueue.pop_front();
      if (not co_await SendAppData(pending.msg, pending.waiter, pending.priority))
        break;
    }

    co_await DrainApplicationData();
    co_await FlushCiphertext();
  }

  runtime::Task<void>
  Session::Tick(llarp_time_t now)
  {
    if (m_Closed)
      co_return;

    if (ShouldPing())
      co_await SendKeepAlive();

    if (TimedOut(now))
      co_await Close();
  }

  runtime::Task<bool>
  Session::SendKeepAlive()
  {
    static const Message_t keepalive{0x00};
    co_await SendMessageBuffer(keepalive, 0);
    co_return true;
  }

  bool
  Session::IsEstablished() const
  {
    return m_Established and not m_Closed;
  }

  bool
  Session::TimedOut(llarp_time_t now) const
  {
    return (now - m_LastRX) > 30s;
  }

  runtime::Task<bool>
  Session::RenegotiateSession()
  {
    co_return false;
  }

  bool
  Session::ShouldPing() const
  {
    return IsEstablished() and (m_Parent->Now() - m_LastTX) > 5s;
  }

  SessionStats
  Session::GetSessionStats() const
  {
    return m_Stats;
  }

  runtime::Task<void>
  Session::HandlePlaintext()
  {
    co_return;
  }
}  // namespace llarp::dtls
