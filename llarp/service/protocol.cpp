#include <llarp/util/alloc.h>
#include <llarp/service/protocol.hpp>
#include <llarp/util/logging.hpp>
#include <algorithm>
#include <llarp/path/path.hpp>
#include <span>
#include <llarp/routing/handler.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("hsproto");

  ProtocolMessage::ProtocolMessage()
  {
    tag.Zero();
  }

  ProtocolMessage::ProtocolMessage(const ConvoTag& t) : tag(t)
  {}

  ProtocolMessage::ProtocolMessage(const ProtocolMessage&) = default;
  ProtocolMessage::ProtocolMessage(ProtocolMessage&&) noexcept = default;
  ProtocolMessage&
  ProtocolMessage::operator=(const ProtocolMessage&) = default;
  ProtocolMessage&
  ProtocolMessage::operator=(ProtocolMessage&&) noexcept = default;

  ProtocolMessage::~ProtocolMessage() = default;

  void
  ProtocolMessage::PutBuffer(std::span<const byte_t> buf)
  {
    payload.resize(buf.size());
    if (not buf.empty())
      memcpy(payload.data(), buf.data(), buf.size());
  }

  void
  ProtocolMessage::PutBuffer(std::vector<byte_t>&& buf) noexcept
  {
    payload = std::move(buf);
  }

  bool
  ProtocolMessage::MessagesFromSender(
      std::span<const ProtocolMessage> msgs, const ServiceInfo& sender)
  {
    return std::ranges::all_of(
        msgs, [&](const ProtocolMessage& msg) { return msg.sender == sender; });
  }

  void
  ProtocolMessage::ProcessAsync(
      path::Path_ptr path, PathID_t from, std::shared_ptr<ProtocolMessage> self)
  {
    if (self == nullptr or self->handler == nullptr)
    {
      log::error(
          logcat,
          "invalid message self={} handler={}",
          self != nullptr,
          self != nullptr and self->handler != nullptr);
      return;
    }
    if (!self->handler->HandleDataMessage(path, from, self))
      log::warning(logcat, "failed to handle data message from {}", path->Name());
  }

  std::vector<char>
  ProtocolMessage::EncodeAuthInfo() const
  {
    std::array<char, 1024> info;
    bt_dict_producer out{info.data(), info.size()};
    out.append("a", static_cast<uint64_t>(proto));
    {
      auto nested = out.append_dict("i");
      serialize::BEncode::encode(nested, introReply);
    }
    {
      auto nested = out.append_dict("s");
      serialize::BEncode::encode(nested, sender);
    }
    out.append("t", tag);
    out.append("v", version);
    const auto view = out.view();
    return std::vector<char>{view.begin(), view.end()};
  }

  ProtocolPayload::ProtocolPayload() = default;

  ProtocolPayload::ProtocolPayload(const byte_t* buf, size_t sz)
  {
    if (sz <= MaxSize)
    {
      if (buf)
        _buf.assign(buf, buf + sz);
      else
        _buf.assign(sz, byte_t{0});
    }
  }

  ProtocolPayload::ProtocolPayload(const ProtocolPayload&) = default;
  ProtocolPayload::ProtocolPayload(ProtocolPayload&&) noexcept = default;
  ProtocolPayload&
  ProtocolPayload::operator=(const ProtocolPayload&) = default;
  ProtocolPayload&
  ProtocolPayload::operator=(ProtocolPayload&&) noexcept = default;
  ProtocolPayload::~ProtocolPayload() = default;

  ProtocolPayload&
  ProtocolPayload::operator=(std::span<const byte_t> buf)
  {
    if (buf.size() <= MaxSize)
      _buf.assign(buf.begin(), buf.end());
    else
      _buf.clear();
    return *this;
  }

  ProtocolPayload&
  ProtocolPayload::operator=(std::vector<byte_t>&& buf)
  {
    if (buf.size() <= MaxSize)
      _buf = std::move(buf);
    else
      _buf.clear();
    return *this;
  }

  void
  ProtocolPayload::Clear()
  {
    if (not _buf.empty())
    {
      llarp::Zero(_buf);
      _buf.clear();
    }
  }

  byte_t*
  ProtocolPayload::data() noexcept
  {
    return _buf.data();
  }

  const byte_t*
  ProtocolPayload::data() const noexcept
  {
    return _buf.data();
  }

  size_t
  ProtocolPayload::size() const noexcept
  {
    return _buf.size();
  }

  bool
  ProtocolPayload::empty() const noexcept
  {
    return _buf.empty();
  }

  byte_t*
  ProtocolPayload::begin() noexcept
  {
    return _buf.data();
  }

  byte_t*
  ProtocolPayload::end() noexcept
  {
    return _buf.data() + _buf.size();
  }

  const byte_t*
  ProtocolPayload::begin() const noexcept
  {
    return _buf.data();
  }

  const byte_t*
  ProtocolPayload::end() const noexcept
  {
    return _buf.data() + _buf.size();
  }

  std::span<byte_t>
  ProtocolPayload::Buffer() noexcept
  {
    return _buf;
  }

  ProtocolFrame::ProtocolFrame() : IMessage{}
  {
    Clear();
  }

  ProtocolFrame::ProtocolFrame(const ProtocolFrame& other)
      : IMessage{other}
      , C(other.C)
      , D(other.D)
      , R(other.R)
      , N(other.N)
      , Z(other.Z)
      , F(other.F)
      , T(other.T)
  {
    S = other.S;
    version = other.version;
  }

  ProtocolFrame::ProtocolFrame(ProtocolFrame&& other) noexcept
      : IMessage{std::move(other)}
      , C(other.C)
      , D(std::move(other.D))
      , R(other.R)
      , N(other.N)
      , Z(other.Z)
      , F(other.F)
      , T(other.T)
  {}

  ProtocolFrame::~ProtocolFrame() = default;

  void
  ProtocolFrame::Clear()
  {
    Zero(C);
    D.Clear();
    F.Zero();
    T.Zero();
    N.Zero();
    Z.Zero();
    R = 0;
    version = constants::proto_version;
  }

  namespace
  {
    bool
    DecryptPayloadBufferInto(
        std::span<byte_t> buf,
        const KeyExchangeNonce& nonce,
        const SharedSecret& sharedkey,
        std::vector<ProtocolMessage>& msgs)
    {
      if (buf.empty())
        return false;
      TunnelNonce n{};
      MemWipe wipe{&n};
      static_assert(KeyExchangeNonce::SIZE == n.size());
      std::ranges::copy(nonce, n.begin());
      CryptoManager::instance()->xchacha20(buf, sharedkey, n);
      auto read = span_const_cast(buf);
      try
      {
        if (buf[0] == 'd')
        {
          auto& msg = msgs.emplace_back();
          serialize::Decode(read, msg);
          return true;
        }
        if (buf[0] == 'l')
        {
          bt_list_consumer list{read};
          while (not list.is_finished())
          {
            auto nested = list.consume_dict_consumer();
            serialize::BEncode::decode(nested, msgs.emplace_back());
          }
          return true;
        }
      }
      catch (const std::exception&)
      {
        return false;
      }
      return false;
    }
  }  // namespace

  bool
  ProtocolFrame::DecryptPayloadInto(
      const SharedSecret& sharedkey, std::vector<ProtocolMessage>& msgs) const
  {
    Encrypted_t tmp = D;
    return DecryptPayloadBufferInto(tmp.Buffer(), N, sharedkey, msgs);
  }

  bool
  ProtocolFrame::DecryptPayloadInPlaceInto(
      const SharedSecret& sharedkey, std::vector<ProtocolMessage>& msgs)
  {
    return DecryptPayloadBufferInto(D.Buffer(), N, sharedkey, msgs);
  }

  bool
  ProtocolFrame::Sign(const Identity& localIdent)
  {
    Z.Zero();
    std::array<byte_t, constants::service_proto_frame_max_size> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    // encode
    try
    {
      serialize::Encode(buf, *this);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "message too big to encode");
      return false;
    }
    // rewind
    buf = llarp::span_consumed(buf_storage, buf);
    // sign
    return localIdent.Sign(Z, buf);
  }

  bool
  ProtocolFrame::EncryptAndSign(
      const ProtocolMessage& msg, const SharedSecret& sessionKey, const Identity& localIdent)
  {
    std::array<byte_t, constants::service_proto_frame_max_size> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    // encode message
    try
    {
      serialize::Encode(buf, msg);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "message too big to encode");
      return false;
    }
    // rewind
    buf = llarp::span_consumed(buf_storage, buf);
    // encrypt
    {
      TunnelNonce n{};
      MemWipe wipe{&n};
      static_assert(decltype(N)::SIZE == n.size());
      std::ranges::copy(N, n.begin());
      CryptoManager::instance()->xchacha20(buf, sessionKey, n);
    }
    // put encrypted buffer
    D = buf;
    // zero out signature
    Z.Zero();
    auto buf2_storage = std::span<byte_t>(tmp);
    auto buf2 = buf2_storage;
    // encode frame
    try
    {
      serialize::Encode(buf2, *this);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "frame too big to encode");
      DumpBuffer(buf2);
      return false;
    }
    // rewind
    buf2 = llarp::span_consumed(buf2_storage, buf2);
    // sign
    if (!localIdent.Sign(Z, buf2))
    {
      log::error(logcat, "failed to sign? wtf?!");
      return false;
    }
    return true;
  }

  bool
  ProtocolFrame::EncryptAndSign(
      std::deque<ProtocolMessage>& msgs, const SharedSecret& sessionKey, const Identity& localIdent)
  {
    if (msgs.empty())
      return false;
    if (msgs.size() == 1)
    {
      if (not EncryptAndSign(msgs.front(), sessionKey, localIdent))
        return false;
      msgs.pop_front();
      return true;
    }
    std::array<byte_t, constants::service_proto_frame_max_size> tmp;
    {
      std::array<byte_t, constants::service_proto_message_max_size> item_tmp;
      bt_list_producer out{
          reinterpret_cast<char*>(tmp.data()), constants::service_proto_message_max_size};
      while (not msgs.empty())
      {
        auto& msg = msgs.front();
        auto item_storage = std::span<byte_t>{item_tmp};
        auto item_buf = item_storage;
        try
        {
          serialize::Encode(item_buf, msg);
        }
        catch (const std::exception&)
        {
          break;
        }
        const auto encoded = llarp::span_consumed(item_storage, item_buf);
        if (out.view().size() + encoded.size() > constants::service_proto_message_max_size)
          break;
        out.append_encoded(
            std::string_view{reinterpret_cast<const char*>(encoded.data()), encoded.size()});
        msgs.pop_front();
      }
      if (out.view().size() <= 2)
        return false;
      auto buf = std::span<byte_t>{tmp.data(), out.view().size()};
      // encrypt
      {
        TunnelNonce n{};
        MemWipe wipe{&n};
        static_assert(decltype(N)::SIZE == n.size());
        std::ranges::copy(N, n.begin());
        CryptoManager::instance()->xchacha20(buf, sessionKey, n);
      }
      // put encrypted buffer
      D = buf;
      // zero out signature
      Z.Zero();
    }
    {
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      // encode frame
      try
      {
        serialize::Encode(buf, *this);
      }
      catch (const std::exception&)
      {
        log::error(logcat, "frame too big to encode");
        DumpBuffer(buf);
        return false;
      }
      // rewind
      buf = llarp::span_consumed(buf_storage, buf);
      // sign
      if (!localIdent.Sign(Z, buf))
      {
        log::error(logcat, "failed to sign? wtf?!");
        return false;
      }
    }
    return true;
  }

  struct IntroAuthGuard
  {
    Endpoint* endpoint = nullptr;
    std::shared_ptr<path::PathSet> epRef;
    std::weak_ptr<bool> alive;
    ConvoTag tag{};

    IntroAuthGuard(
        Endpoint* ep,
        std::shared_ptr<path::PathSet> ref,
        std::weak_ptr<bool> a,
        ConvoTag t) noexcept
        : endpoint{ep}, epRef{std::move(ref)}, alive{std::move(a)}, tag{t}
    {}

    IntroAuthGuard(const IntroAuthGuard&) = delete;
    IntroAuthGuard&
    operator=(const IntroAuthGuard&) = delete;

    ~IntroAuthGuard()
    {
      if (not endpoint or tag.IsZero())
        return;
      auto a = alive.lock();
      if (not a)
        return;
      auto& actor = endpoint->actor();
      if (actor.on_actor())
      {
        endpoint->EndIntroAuth(tag);
      }
      else if (actor.running())
      {
        actor.dispatch([ep = endpoint, ref = std::move(epRef), w = alive, t = tag]() {
          (void)ref;
          if (auto still = w.lock())
            ep->EndIntroAuth(t);
        });
      }
    }
  };

  struct AsyncFrameDecrypt
  {
    path::Path_ptr path;
    EventLoop_ptr loop;
    std::vector<ProtocolMessage> msgs;
    const Identity m_LocalIdentity;
    Endpoint* handler;
    std::shared_ptr<path::PathSet> epRef;
    std::weak_ptr<bool> handlerAlive;
    const ProtocolFrame frame;
    const Introduction fromIntro;

    AsyncFrameDecrypt(
        EventLoop_ptr l,
        const Identity& localIdent,
        Endpoint* h,
        const ProtocolFrame& f,
        const Introduction& recvIntro)
        : loop(std::move(l))
        , m_LocalIdentity(localIdent)
        , handler(h)
        , epRef(h->GetSelf())
        , handlerAlive(h->AliveToken())
        , frame(f)
        , fromIntro(recvIntro)
    {}

    static void
    Work(std::shared_ptr<AsyncFrameDecrypt> self)
    {
      auto crypto = CryptoManager::instance();
      SharedSecret K;
      SharedSecret sharedKey;
      // copy ciphertext only (C is 1 KiB and untouched) so self->frame.Verify can run on original D
      ProtocolPayload payload_copy = self->frame.D;
      if (!crypto->pqe_decrypt(self->frame.C, K, pq_keypair_to_secret(self->m_LocalIdentity.pq)))
      {
        log::error(logcat, "pqke failed C={}", self->frame.C);
        return;
      }
      // decrypt
      auto buf = payload_copy.Buffer();
      if (buf.empty())
        return;
      {
        TunnelNonce n{};
        MemWipe wipe{&n};
        static_assert(decltype(self->frame.N)::SIZE == n.size());
        std::ranges::copy(self->frame.N, n.begin());
        crypto->xchacha20(buf, K, n);
      }
      auto read = span_const_cast(buf);
      try
      {
        if (buf[0] == 'd')
        {
          auto& msg = self->msgs.emplace_back();
          serialize::Decode(read, msg);
        }
        else
        {
          log::error(logcat, "intro frame payload must be a single protocol message");
          return;
        }
      }
      catch (const std::exception&)
      {
        return;
      }

      if (self->msgs.empty())
        return;

      const auto& sender = self->msgs[0].sender;
      // verify signature of outer message after we parsed the inner message
      if (!self->frame.Verify(sender))
      {
        log::error(
            logcat,
            "intro frame has invalid signature Z={} from {}",
            self->frame.Z,
            sender.Addr().ToString());
        return;
      }
      if (not ProtocolMessage::MessagesFromSender(self->msgs, sender))
      {
        log::error(logcat, "intro frame inner sender does not match verified signer");
        return;
      }
      if (self->msgs[0].tag.IsZero())
      {
        log::error(logcat, "dropping intro frame with zero convo tag from {}", sender.Addr());
        return;
      }
      // KEX (pure crypto on worker thread)
      {
        // PKE (A, B, N)
        SharedSecret sharedSecret;
        auto* crypto = CryptoManager::instance();
        path_dh_func dh_server = [crypto](
                                     SharedSecret& shared,
                                     const PubKey& pk,
                                     const SecretKey& sk,
                                     const KeyExchangeNonce& nonce) {
          return crypto->dh_server(shared, pk, sk, nonce);
        };

        if (not self->m_LocalIdentity.KeyExchange(dh_server, sharedSecret, sender, self->frame.N))
        {
          log::error(logcat, "x25519 key exchange failed");
          return;
        }
        std::array<byte_t, 64> tmp{};
        MemWipe wipe{&tmp};
        // K
        std::ranges::copy(K, tmp.begin());
        // S = HS( K + PKE( A, B, N))
        std::ranges::copy(sharedSecret, tmp.begin() + 32);
        {
          ShortHash h{};
          MemWipe hash_wipe{&h};
          static_assert(h.size() == sharedKey.size());
          crypto->shorthash(h, std::span<byte_t>(tmp));
          sharedKey = h.data();
        }
      }

      // Dispatch Endpoint session lookup and auth handling onto the endpoint actor.
      if (not self->epRef or not self->handlerAlive.lock())
        return;
      auto* handler = self->handler;
      auto& handlerActor = handler->actor();
      handlerActor.dispatch(
          [ctx = std::move(self), key = sharedKey]() mutable -> runtime::Task<void> {
            auto alive = ctx->handlerAlive.lock();
            if (not alive or ctx->msgs.empty())
              co_return;
            std::vector<std::shared_ptr<IntroAuthGuard>> guards;
            guards.reserve(ctx->msgs.size());
            for (const auto& intro_msg : ctx->msgs)
            {
              if (intro_msg.tag.IsZero())
              {
                log::error(logcat, "dropping intro frame with zero convo tag");
                co_return;
              }
              if (not ctx->handler->BeginIntroAuth(intro_msg.tag))
              {
                log::error(logcat, "dropping duplicate or in-flight convo tag T={}", intro_msg.tag);
                co_return;
              }
              guards.push_back(
                  std::make_shared<IntroAuthGuard>(
                      ctx->handler, ctx->epRef, ctx->handlerAlive, intro_msg.tag));
            }

            const PathID_t from = ctx->frame.F;
            for (size_t i = 0; i < ctx->msgs.size(); ++i)
            {
              auto msg_ptr = std::make_shared<ProtocolMessage>(std::move(ctx->msgs[i]));
              msg_ptr->handler = ctx->handler;
              msg_ptr->tunnel_flags = ctx->frame.tunnel_flags;
              auto& ctxHandlerActor = ctx->handler->actor();
              ctxHandlerActor.dispatch(
                  [frame_ctx = ctx,
                   &ctxHandlerActor,
                   m = std::move(msg_ptr),
                   reply_from = from,
                   sharedKey = key,
                   auth_guard = std::move(guards[i])]() mutable -> runtime::Task<void> {
                    auto alive_before = frame_ctx->handlerAlive.lock();
                    if (not alive_before)
                      co_return;
                    auto maybe_result = co_await frame_ctx->handler->AsyncProcessAuthMessage(m);
                    if (not maybe_result)
                      co_return;
                    co_await ctxHandlerActor.invoke(
                        [&frame_ctx, &maybe_result, &m, &sharedKey, &auth_guard, &reply_from]() {
                          auto still_alive = frame_ctx->handlerAlive.lock();
                          if (not still_alive)
                            return;
                          auto& result = *maybe_result;
                          auto* h = frame_ctx->handler;
                          if (result.code == AuthResultCode::eAuthAccepted)
                          {
                            if (h->HasConvoTag(m->tag)
                                or not h->InsertSessionIfAbsent(
                                    m->tag, m->sender, true, m->introReply, sharedKey))
                            {
                              log::error(
                                  logcat, "dropping duplicate convo tag after auth T={}", m->tag);
                              return;
                            }
                            auth_guard.reset();
                            h->SendAuthResult(frame_ctx->path, reply_from, m->tag, result);
                            log::info(
                                logcat, "auth okay for T={} from {}", m->tag, m->sender.Addr());
                            ProtocolMessage::ProcessAsync(frame_ctx->path, reply_from, m);
                          }
                          else
                          {
                            log::warning(
                                logcat, "auth not okay for T={}: {}", m->tag, result.reason);
                          }
                        });
                  });
            }
          });
    }
  };

  ProtocolFrame&
  ProtocolFrame::operator=(const ProtocolFrame& other)
  {
    if (this == &other)
      return *this;
    IMessage::operator=(other);
    C = other.C;
    D = other.D;
    F = other.F;
    N = other.N;
    Z = other.Z;
    T = other.T;
    R = other.R;
    S = other.S;
    version = other.version;
    return *this;
  }

  ProtocolFrame&
  ProtocolFrame::operator=(ProtocolFrame&& other) noexcept
  {
    if (this == &other)
      return *this;
    IMessage::operator=(std::move(other));
    C = other.C;
    D = std::move(other.D);
    F = other.F;
    N = other.N;
    Z = other.Z;
    T = other.T;
    R = other.R;
    return *this;
  }

  namespace
  {
    runtime::Task<void>
    RunAsyncFrameDecrypt(AbstractRouter* router, std::shared_ptr<AsyncFrameDecrypt> dh)
    {
      auto& worker = router->workerActor();
      co_await worker.invoke([&dh]() { AsyncFrameDecrypt::Work(std::move(dh)); });
    }

    void
    DecryptAndEnqueueFastFrame(
        path::Path_ptr& recvPath,
        ProtocolFrame& frame,
        const SharedSecret& shared,
        const ServiceInfo& si,
        Endpoint* handler,
        const std::shared_ptr<path::PathSet>& epRef,
        const std::weak_ptr<bool>& handlerAlive,
        thread::KeyedTicket& ticket)
    {
      bool ok = frame.Verify(si);
      std::vector<ProtocolMessage> rawMsgs;
      if (not ok)
      {
        log::error(logcat, "Signature failure from {}", si.Addr());
      }
      else if (not frame.DecryptPayloadInPlaceInto(shared, rawMsgs))
      {
        log::error(logcat, "failed to decrypt message from {}", si.Addr());
        ok = false;
      }
      else if (not ProtocolMessage::MessagesFromSender(rawMsgs, si))
      {
        log::error(logcat, "inner sender does not match session identity {}", si.Addr());
        ok = false;
      }

      if (ok)
      {
        std::vector<std::shared_ptr<ProtocolMessage>> result;
        result.reserve(rawMsgs.size());
        for (auto& msg : rawMsgs)
        {
          auto msg_ptr = std::make_shared<ProtocolMessage>(std::move(msg));
          msg_ptr->handler = handler;
          msg_ptr->tag = frame.T;
          msg_ptr->tunnel_flags = frame.tunnel_flags;
          result.push_back(std::move(msg_ptr));
        }
        if (auto alive = handlerAlive.lock())
          handler->EnqueueOrderedRecv(
              frame.T, std::move(ticket), std::move(recvPath), frame.F, std::move(result));
        (void)epRef;
        return;
      }

      if (auto alive = handlerAlive.lock())
        handler->DropOrderedRecv(frame.T, ticket);
      (void)epRef;
    }

    runtime::Task<void>
    RunFastFrameDecrypt(
        AbstractRouter* router,
        path::Path_ptr recvPath,
        ProtocolFrame frame,
        SharedSecret shared,
        ServiceInfo si,
        Endpoint* handler,
        std::shared_ptr<path::PathSet> epRef,
        std::weak_ptr<bool> handlerAlive,
        thread::KeyedTicket ticket)
    {
      auto& worker = router->workerActor();
      co_await worker.invoke([&, handler]() {
        DecryptAndEnqueueFastFrame(
            recvPath, frame, shared, si, handler, epRef, handlerAlive, ticket);
      });
    }
  }  // namespace

  void
  ProtocolFrame::SpawnFastDecrypt(
      const EventLoop_ptr& loop,
      path::Path_ptr recvPath,
      ProtocolFrame frame,
      SharedSecret shared,
      ServiceInfo si,
      Endpoint* handler,
      thread::KeyedTicket ticket)
  {
    auto epRef = handler->GetSelf();
    auto handlerAlive = handler->AliveToken();
    loop->spawn(RunFastFrameDecrypt(
        handler->Router(),
        std::move(recvPath),
        std::move(frame),
        std::move(shared),
        std::move(si),
        handler,
        std::move(epRef),
        std::move(handlerAlive),
        std::move(ticket)));
  }

  runtime::Task<std::optional<std::vector<std::shared_ptr<ProtocolMessage>>>>
  ProtocolFrame::AsyncDecryptAndVerify(
      EventLoop_ptr loop,
      path::Path_ptr recvPath,
      const Identity& localIdent,
      Endpoint* handler,
      bool returnOnActor) const
  {
    ProtocolFrame frame = *this;
    if (frame.T.IsZero())
    {
      // we need to dh
      auto dh =
          std::make_shared<AsyncFrameDecrypt>(loop, localIdent, handler, frame, recvPath->intro);
      dh->path = std::move(recvPath);
      loop->spawn(RunAsyncFrameDecrypt(handler->Router(), std::move(dh)));
      co_return std::vector<std::shared_ptr<ProtocolMessage>>{};
    }

    SharedSecret shared{};
    ServiceInfo si{};
    if (!handler->GetCachedSessionKeyFor(frame.T, shared))
    {
      log::error(logcat, "No cached session for T={}", frame.T);
      co_return std::nullopt;
    }
    if (shared.IsZero())
    {
      log::error(logcat, "bad cached session key for T={}", frame.T);
      co_return std::nullopt;
    }

    if (!handler->GetSenderFor(frame.T, si))
    {
      log::error(logcat, "No sender for T={}", frame.T);
      co_return std::nullopt;
    }
    if (si.Addr().IsZero())
    {
      log::error(logcat, "Bad sender for T={}", frame.T);
      co_return std::nullopt;
    }

    auto epRef = handler->GetSelf();
    auto handlerAlive = handler->AliveToken();
    auto* router = handler->Router();
    auto ticket = handler->AllocateRecvTicket(frame.T);
    auto& worker = router->workerActor();

    auto [ok, result] = co_await worker.invoke(
        [&,
         handler,
         returnOnActor]() -> std::pair<bool, std::vector<std::shared_ptr<ProtocolMessage>>> {
          bool ok = frame.Verify(si);
          std::vector<ProtocolMessage> rawMsgs;
          if (not ok)
          {
            log::error(logcat, "Signature failure from {}", si.Addr());
          }
          else if (not frame.DecryptPayloadInto(shared, rawMsgs))
          {
            log::error(logcat, "failed to decrypt message from {}", si.Addr());
            ok = false;
          }
          else if (not ProtocolMessage::MessagesFromSender(rawMsgs, si))
          {
            log::error(logcat, "inner sender does not match session identity {}", si.Addr());
            ok = false;
          }

          if (not ok)
          {
            if (auto alive = handlerAlive.lock())
              handler->DropOrderedRecv(frame.T, ticket);
            (void)epRef;
            return {false, {}};
          }

          std::vector<std::shared_ptr<ProtocolMessage>> result;
          result.reserve(rawMsgs.size());
          for (auto& msg : rawMsgs)
          {
            auto msg_ptr = std::make_shared<ProtocolMessage>(std::move(msg));
            msg_ptr->handler = handler;
            msg_ptr->tag = frame.T;
            msg_ptr->tunnel_flags = frame.tunnel_flags;
            result.push_back(std::move(msg_ptr));
          }

          if (not returnOnActor)
          {
            if (auto alive = handlerAlive.lock())
              handler->EnqueueOrderedRecv(
                  frame.T, std::move(ticket), std::move(recvPath), frame.F, std::move(result));
            (void)epRef;
            return {true, {}};
          }

          if (auto alive = handlerAlive.lock())
          {
            auto queued = result;
            handler->EnqueueOrderedRecv(
                frame.T, std::move(ticket), std::move(recvPath), frame.F, std::move(queued));
          }

          return {true, std::move(result)};
        });

    if (ok and not returnOnActor)
      co_return std::vector<std::shared_ptr<ProtocolMessage>>{};

    auto& handlerActor = handler->actor();
    co_return co_await handlerActor.invoke(
        [&epRef, ok, &result]() -> std::optional<std::vector<std::shared_ptr<ProtocolMessage>>> {
          (void)epRef;
          if (not ok)
            return std::nullopt;
          return std::move(result);
        });
  }

  bool
  ProtocolFrame::operator==(const ProtocolFrame& other) const
  {
    return C == other.C && D == other.D && N == other.N && Z == other.Z && T == other.T
        && S == other.S && version == other.version;
  }

  bool
  ProtocolFrame::operator!=(const ProtocolFrame& other) const
  {
    return not(*this == other);
  }

  size_t
  ProtocolFrame::overhead() const noexcept
  {
    return IMessage::overhead() + overhead_for(C) + overhead_for(R) + overhead_for(N)
        + overhead_for(F) + overhead_for(T) + overhead_for(Z);
  }

  size_t
  ProtocolFrame::total_size() const noexcept
  {
    using routing::detail::bencode_int_size;
    using routing::detail::bencode_span_size;
    // Matches BEncode::encode(bt_dict_producer&, const service::ProtocolFrame&):
    // 'd' + "1:A1:H" + optional C, D, N, R, T + mandatory F, V, Z + 'e'
    constexpr size_t KeySize = 3;  // "1:<single-char key>"
    size_t sz = 2 + KeySize + 3;   // "d1:A1:H...e"
    if (not IsZero(C))
      sz += KeySize + bencode_span_size(C.size());
    if (D.size() > 0)
      sz += KeySize + bencode_span_size(D.size());
    sz += KeySize + bencode_span_size(F.size());
    if (not N.IsZero())
      sz += KeySize + bencode_span_size(N.size());
    if (R)
      sz += KeySize + bencode_int_size(R);
    if (not T.IsZero())
      sz += KeySize + bencode_span_size(T.size());
    sz += KeySize + bencode_int_size(version);
    sz += KeySize + bencode_span_size(Z.size());
    return sz;
  }

  bool
  ProtocolFrame::Verify(const ServiceInfo& svc) const
  {
    // Serialize directly with zeroed signature without copying ProtocolFrame (~3.3 KiB) or
    // zero-initializing the 4 KiB stack serialization buffer.
    std::array<byte_t, constants::service_proto_frame_max_size> tmp;
    try
    {
      bt_dict_producer out{reinterpret_cast<char*>(tmp.data()), tmp.size()};
      serialize::BEncode::encode(out, *this, true);
      const auto view = out.view<byte_t>();
      return svc.Verify(view, Z);
    }
    catch (const std::exception&)
    {
      log::error(logcat, "bencode fail");
      return false;
    }
  }

  runtime::Task<bool>
  ProtocolFrame::HandleMessage(routing::IMessageHandler* h, AbstractRouter* /*r*/)
  {
    return h->HandleHiddenServiceFrame(std::move(*this));
  }
}  // namespace llarp::service
