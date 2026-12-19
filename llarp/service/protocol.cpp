#include <llarp/util/alloc.h>
#include "protocol.hpp"
#include <algorithm>
#include <llarp/path/path.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/mem.hpp>
#include "endpoint.hpp"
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

  ProtocolMessage::~ProtocolMessage() = default;

  void
  ProtocolMessage::PutBuffer(std::span<const byte_t> buf)
  {
    payload.resize(buf.size());
    memcpy(payload.data(), buf.data(), buf.size());
  }

  void
  ProtocolMessage::ProcessAsync(
      path::Path_ptr path, PathID_t from, std::shared_ptr<ProtocolMessage> self)
  {
    if (self == nullptr or self->handler == nullptr)
    {
      log::error(
          logcat, "invalid message path={} handler={}", self != nullptr, self->handler != nullptr);
      return;
    }
    if (!self->handler->HandleDataMessage(path, from, self))
      LogWarn("failed to handle data message from ", path->Name());
  }

  bool
  ProtocolMessage::BDecode(std::span<const byte_t>& buf)
  {
    return bencode_decode_dict(*this, buf);
  }

  bool
  ProtocolMessage::DecodeKey(std::span<const byte_t> k, std::span<const byte_t>& buf)
  {
    bool read = false;
    if (!BEncodeMaybeReadDictInt("a", proto, read, k, buf))
      return false;
    if (llarp::span_starts_with(k, "d"))
    {
      std::span<const byte_t> strbuf;
      if (!bencode_read_string(buf, strbuf))
        return false;
      PutBuffer(strbuf);
      return true;
    }
    if (!BEncodeMaybeReadDictEntry("i", introReply, read, k, buf))
      return false;
    if (!BEncodeMaybeReadDictInt("n", seqno, read, k, buf))
      return false;
    if (!BEncodeMaybeReadDictEntry("s", sender, read, k, buf))
      return false;
    if (!BEncodeMaybeReadDictEntry("t", tag, read, k, buf))
      return false;
    if (!BEncodeMaybeReadDictInt("v", version, read, k, buf))
      return false;
    return read;
  }

  bool
  ProtocolMessage::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;
    if (!BEncodeWriteDictInt("a", proto, buf))
      return false;
    if (not payload.empty())
    {
      if (!bencode_write_bytestring(buf, "d", 1))
        return false;
      if (!bencode_write_bytestring(buf, payload.data(), payload.size()))
        return false;
    }
    if (!BEncodeWriteDictEntry("i", introReply, buf))
      return false;
    if (!BEncodeWriteDictInt("n", seqno, buf))
      return false;
    if (!BEncodeWriteDictEntry("s", sender, buf))
      return false;
    if (!tag.IsZero())
    {
      if (!BEncodeWriteDictEntry("t", tag, buf))
        return false;
    }
    if (!BEncodeWriteDictInt("v", version, buf))
      return false;
    return bencode_end(buf);
  }

  std::vector<char>
  ProtocolMessage::EncodeAuthInfo() const
  {
    std::array<byte_t, 1024> info;
    auto storage = std::span<byte_t>{info};
    auto buf = storage;
    if (not bencode_start_dict(buf))
      throw std::runtime_error("impossibly small buffer");
    if (not BEncodeWriteDictInt("a", proto, buf))
      throw std::runtime_error("impossibly small buffer");
    if (not BEncodeWriteDictEntry("i", introReply, buf))
      throw std::runtime_error("impossibly small buffer");
    if (not BEncodeWriteDictEntry("s", sender, buf))
      throw std::runtime_error("impossibly small buffer");
    if (not BEncodeWriteDictEntry("t", tag, buf))
      throw std::runtime_error("impossibly small buffer");
    if (not BEncodeWriteDictInt("v", version, buf))
      throw std::runtime_error("impossibly small buffer");
    if (not bencode_end(buf))
      throw std::runtime_error("impossibly small buffer");
    const auto written = llarp::span_consumed(storage, buf);
    std::vector<char> data;
    data.resize(written.size());
    std::ranges::copy(written, data.data());
    return data;
  }

  ProtocolFrame::~ProtocolFrame() = default;

  bool
  ProtocolFrame::BEncode(std::span<byte_t>& buf) const
  {
    if (!bencode_start_dict(buf))
      return false;

    if (!BEncodeWriteDictMsgType(buf, "A", "H"))
      return false;
    if (not IsZero(C))
    {
      if (!BEncodeWriteDictEntry("C", C, buf))
        return false;
    }
    if (D.size() > 0)
    {
      if (!BEncodeWriteDictEntry("D", D, buf))
        return false;
    }
    if (!BEncodeWriteDictEntry("F", F, buf))
      return false;
    if (!N.IsZero())
    {
      if (!BEncodeWriteDictEntry("N", N, buf))
        return false;
    }
    if (R)
    {
      if (!BEncodeWriteDictInt("R", R, buf))
        return false;
    }
    if (!T.IsZero())
    {
      if (!BEncodeWriteDictEntry("T", T, buf))
        return false;
    }
    if (!BEncodeWriteDictInt("V", version, buf))
      return false;
    if (!BEncodeWriteDictEntry("Z", Z, buf))
      return false;
    return bencode_end(buf);
  }

  bool
  ProtocolFrame::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
  {
    bool read = false;
    if (llarp::span_starts_with(key, "A"))
    {
      std::span<const byte_t> strbuf;
      if (!bencode_read_string(val, strbuf))
        return false;
      if (strbuf.size() != 1)
        return false;
      return strbuf.front() == 'H';
    }
    if (!BEncodeMaybeReadDictEntry("D", D, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictEntry("F", F, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictEntry("C", C, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictEntry("N", N, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictInt("S", S, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictInt("R", R, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictEntry("T", T, read, key, val))
      return false;
    if (!BEncodeMaybeVerifyVersion("V", version, llarp::constants::proto_version, read, key, val))
      return false;
    if (!BEncodeMaybeReadDictEntry("Z", Z, read, key, val))
      return false;
    return read;
  }

  bool
  ProtocolFrame::DecryptPayloadInto(
      const SharedSecret& sharedkey, std::vector<ProtocolMessage>& msgs) const
  {
    Encrypted_t tmp = D;
    auto buf = tmp.Buffer();
    TunnelNonce n{};
    MemWipe wipe{&n};
    static_assert(decltype(N)::SIZE == n.size());
    std::ranges::copy(N, n.begin());
    CryptoManager::instance()->xchacha20(buf, sharedkey, n);
    auto read = span_const_cast(buf);
    if (buf[0] == 'd')
    {
      auto& msg = msgs.emplace_back();
      return bencode_decode_dict(msg, read);
    }
    if (buf[0] == 'l')
      return BEncodeReadList(msgs, read);
    return false;
  }

  bool
  ProtocolFrame::Sign(const Identity& localIdent)
  {
    Z.Zero();
    std::array<byte_t, constants::service_proto_frame_max_size> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    // encode
    if (!BEncode(buf))
    {
      LogError("message too big to encode");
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
    std::array<byte_t, constants::service_proto_frame_max_size> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    // encode message
    if (!msg.BEncode(buf))
    {
      LogError("message too big to encode");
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
    if (!BEncode(buf2))
    {
      LogError("frame too big to encode");
      DumpBuffer(buf2);
      return false;
    }
    // rewind
    buf2 = llarp::span_consumed(buf2_storage, buf2);
    // sign
    if (!localIdent.Sign(Z, buf2))
    {
      LogError("failed to sign? wtf?!");
      return false;
    }
    return true;
  }

  bool
  ProtocolFrame::EncryptAndSign(
      std::deque<ProtocolMessage>& msgs, const SharedSecret& sessionKey, const Identity& localIdent)
  {
    {
      std::array<byte_t, constants::service_proto_message_max_size> tmp{};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      if (not bencode_start_list(buf))
        return false;
      while (not msgs.empty())
      {
        auto& msg = msgs.front();
        // encode message
        auto saved = buf;
        if (not msg.BEncode(buf))
        {
          // too big, stop here.
          buf = saved;
          break;
        }
        msgs.pop_front();
      }
      if (not bencode_end(buf))
        return false;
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
    }
    {
      std::array<uint8_t, constants::service_proto_frame_max_size> tmp{};
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      // encode frame
      if (!BEncode(buf))
      {
        LogError("frame too big to encode");
        DumpBuffer(buf);
        return false;
      }
      // rewind
      buf = llarp::span_consumed(buf_storage, buf);
      // sign
      if (!localIdent.Sign(Z, buf))
      {
        LogError("failed to sign? wtf?!");
        return false;
      }
    }
    return true;
  }

  struct AsyncFrameDecrypt
  {
    path::Path_ptr path;
    EventLoop_ptr loop;
    std::vector<ProtocolMessage> msgs;
    const Identity m_LocalIdentity;
    Endpoint* handler;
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
      // copy
      ProtocolFrame frame(self->frame);
      if (!crypto->pqe_decrypt(self->frame.C, K, pq_keypair_to_secret(self->m_LocalIdentity.pq)))
      {
        LogError("pqke failed C=", self->frame.C);
        return;
      }
      // decrypt
      auto buf = frame.D.Buffer();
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
      if (buf[0] == 'd')
      {
        auto& msg = self->msgs.emplace_back();
        if (not bencode_decode_dict(msg, read))
          return;
      }
      else if (buf[0] == 'l')
      {
        if (not BEncodeReadList(self->msgs, read))
          return;
      }
      else
        return;

      if (self->msgs.empty())
        return;

      const auto& sender = self->msgs[0].sender;
      // verify signature of outer message after we parsed the inner message
      if (!self->frame.Verify(sender))
      {
        LogError(
            "intro frame has invalid signature Z=",
            self->frame.Z,
            " from ",
            sender.Addr().ToString());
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
          LogError("x25519 key exchange failed");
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
      auto* handler = self->handler;
      handler->actor().dispatch(
          [ctx = std::move(self), key = sharedKey]() mutable -> runtime::Task<void> {
            auto alive = ctx->handlerAlive.lock();
            if (not alive)
              co_return;
            if (ctx->msgs.empty())
              co_return;
            if (ctx->handler->HasConvoTag(ctx->msgs[0].tag))
            {
              LogError("dropping duplicate convo tag T=", ctx->msgs[0].tag);
              co_return;
            }

            const PathID_t from = ctx->frame.F;
            for (auto& msg : ctx->msgs)
            {
              auto msg_ptr = std::make_shared<ProtocolMessage>(std::move(msg));
              msg_ptr->handler = ctx->handler;
              ctx->handler->actor().dispatch(
                  [frame_ctx = ctx, m = std::move(msg_ptr), reply_from = from, sharedKey = key]()
                      -> runtime::Task<void> {
                    auto maybe_result = co_await frame_ctx->handler->AsyncProcessAuthMessage(m);
                    if (not maybe_result)
                      co_return;
                    if (not co_await frame_ctx->handler->actor().schedule())
                      co_return;
                    auto still_alive = frame_ctx->handlerAlive.lock();
                    if (not still_alive)
                      co_return;
                    auto& result = *maybe_result;
                    auto* h = frame_ctx->handler;
                    if (result.code == AuthResultCode::eAuthAccepted)
                    {
                      if (h->WantsOutboundSession(m->sender.Addr()))
                      {
                        h->PutSenderFor(m->tag, m->sender, false);
                      }
                      else
                      {
                        h->PutSenderFor(m->tag, m->sender, true);
                      }
                      h->PutReplyIntroFor(m->tag, m->introReply);
                      h->PutCachedSessionKeyFor(m->tag, sharedKey);
                      h->SendAuthResult(frame_ctx->path, reply_from, m->tag, result);
                      LogInfo("auth okay for T=", m->tag, " from ", m->sender.Addr());
                      ProtocolMessage::ProcessAsync(frame_ctx->path, reply_from, m);
                    }
                    else
                    {
                      LogWarn("auth not okay for T=", m->tag, ": ", result.reason);
                    }
                  });
            }
          });
    }
  };

  ProtocolFrame&
  ProtocolFrame::operator=(const ProtocolFrame& other)
  {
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

  namespace
  {
    runtime::Task<void>
    RunAsyncFrameDecrypt(AbstractRouter* router, std::shared_ptr<AsyncFrameDecrypt> dh)
    {
      co_await router->ScheduleWork();
      AsyncFrameDecrypt::Work(std::move(dh));
    }
  }  // namespace

  runtime::Task<std::optional<std::vector<std::shared_ptr<ProtocolMessage>>>>
  ProtocolFrame::AsyncDecryptAndVerify(
      EventLoop_ptr loop,
      path::Path_ptr recvPath,
      const Identity& localIdent,
      Endpoint* handler) const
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
      LogError("No cached session for T=", frame.T);
      co_return std::nullopt;
    }
    if (shared.IsZero())
    {
      LogError("bad cached session key for T=", frame.T);
      co_return std::nullopt;
    }

    if (!handler->GetSenderFor(frame.T, si))
    {
      LogError("No sender for T=", frame.T);
      co_return std::nullopt;
    }
    if (si.Addr().IsZero())
    {
      LogError("Bad sender for T=", frame.T);
      co_return std::nullopt;
    }

    auto epRef = handler->GetSelf();
    auto handlerAlive = handler->AliveToken();
    auto* router = handler->Router();
    co_await router->ScheduleWork();

    bool ok = frame.Verify(si);
    std::vector<ProtocolMessage> rawMsgs;
    if (not ok)
    {
      LogError("Signature failure from ", si.Addr());
    }
    else if (not frame.DecryptPayloadInto(shared, rawMsgs))
    {
      LogError("failed to decrypt message from ", si.Addr());
      ok = false;
    }

    co_await handler->actor().schedule();
    auto alive = handlerAlive.lock();
    if (not alive)
      co_return std::vector<std::shared_ptr<ProtocolMessage>>{};
    if (not ok)
      co_return std::nullopt;

    std::vector<std::shared_ptr<ProtocolMessage>> result;
    result.reserve(rawMsgs.size());
    for (auto& msg : rawMsgs)
    {
      auto msg_ptr = std::make_shared<ProtocolMessage>(std::move(msg));
      msg_ptr->handler = handler;
      msg_ptr->tag = frame.T;
      result.push_back(msg_ptr);
      RecvDataEvent ev;
      ev.fromPath = recvPath;
      ev.pathid = frame.F;
      ev.msg = std::move(msg_ptr);
      handler->QueueRecvData(std::move(ev));
    }
    (void)epRef;
    co_return result;
  }

  bool
  ProtocolFrame::operator==(const ProtocolFrame& other) const
  {
    return C == other.C && D == other.D && N == other.N && Z == other.Z && T == other.T
        && S == other.S && version == other.version;
  }

  size_t
  ProtocolFrame::overhead() const noexcept
  {
    return IMessage::overhead() + overhead_for(C) + overhead_for(R) + overhead_for(N)
        + overhead_for(F) + overhead_for(T) + overhead_for(Z);
  }

  bool
  ProtocolFrame::Verify(const ServiceInfo& svc) const
  {
    ProtocolFrame copy(*this);
    // save signature
    // zero out signature for verify
    copy.Z.Zero();
    // serialize
    std::array<byte_t, constants::service_proto_frame_max_size> tmp{};
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    if (!copy.BEncode(buf))
    {
      LogError("bencode fail");
      return false;
    }

    // rewind buffer
    buf = llarp::span_consumed(buf_storage, buf);
    // verify
    return svc.Verify(buf, Z);
  }

  runtime::Task<bool>
  ProtocolFrame::HandleMessage(routing::IMessageHandler* h, AbstractRouter* /*r*/) const
  {
    co_return co_await h->HandleHiddenServiceFrame(*this);
  }
}  // namespace llarp::service
