#include <llarp/util/alloc.h>
#include <llarp/service/async_key_exchange.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/util/logging.hpp>
#include <utility>
#include <algorithm>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  AsyncKeyExchange::AsyncKeyExchange(
      EventLoop_ptr l,
      ServiceInfo r,
      const Identity& localident,
      const PQPubKey& introsetPubKey,
      const Introduction& remote,
      IDataHandler* h,
      const ConvoTag& t,
      ProtocolType proto)
      : loop(std::move(l))
      , introPubKey(introsetPubKey)
      , remoteIntro(remote)
      , handler(h)
      , tag(t)
      , m_remote(std::move(r))
      , m_LocalIdentity(localident)
  {
    msg.proto = proto;
  }

  runtime::Task<std::shared_ptr<ProtocolFrame>>
  AsyncKeyExchange::EncryptAsync(AbstractRouter* router, std::shared_ptr<ProtocolFrame> frame)
  {
    auto self = shared_from_this();
    co_await router->ScheduleWork();

    // derive ntru session key component
    SharedSecret K;
    MemWipe wipeK{&K};
    auto crypto = CryptoManager::instance();
    crypto->pqe_encrypt(frame->C, K, self->introPubKey);
    // randomize Nonce
    Randomize(frame->N);
    // compute post handshake session key
    // PKE (A, B, N)
    SharedSecret sharedSecret;
    MemWipe wipeShared{&sharedSecret};
    path_dh_func dh_client = [crypto](
                                 SharedSecret& shared,
                                 const PubKey& pk,
                                 const SecretKey& sk,
                                 const KeyExchangeNonce& nonce) {
      return crypto->dh_client(shared, pk, sk, nonce);
    };
    if (!self->m_LocalIdentity.KeyExchange(dh_client, sharedSecret, self->m_remote, frame->N))
    {
      log::error(logcat, "failed to derive x25519 shared key component");
      co_return nullptr;
    }
    std::array<byte_t, 64> tmp = {{0}};
    MemWipe wipeTmp{&tmp};
    // K
    std::ranges::copy(K, tmp.begin());
    // H (K + PKE(A, B, N))
    std::ranges::copy(sharedSecret, tmp.begin() + 32);
    {
      ShortHash h{};
      MemWipe w{&h};
      crypto->shorthash(h, std::span<byte_t>(tmp));
      static_assert(decltype(self->sharedKey)::SIZE == h.size());
      self->sharedKey = h.data();
    }
    // set tag
    self->msg.tag = self->tag;
    // set sender
    self->msg.sender = self->m_LocalIdentity.pub;
    // set version
    self->msg.version = llarp::constants::proto_version;
    // encrypt and sign
    if (not frame->EncryptAndSign(self->msg, K, self->m_LocalIdentity))
    {
      log::error(logcat, "failed to encrypt and sign");
      co_return nullptr;
    }

    auto& handlerActor = self->handler->actor();
    co_return co_await handlerActor.invoke([&self, &frame]() -> std::shared_ptr<ProtocolFrame> {
      // put values
      self->handler->PutSenderFor(self->msg.tag, self->m_remote, false);
      self->handler->PutCachedSessionKeyFor(self->msg.tag, self->sharedKey);
      self->handler->PutIntroFor(self->msg.tag, self->remoteIntro);
      self->handler->PutReplyIntroFor(self->msg.tag, self->msg.introReply);
      return frame;
    });
  }
}  // namespace llarp::service
