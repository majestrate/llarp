#include <llarp/util/alloc.h>
#include <llarp/exit/exit_messages.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/serialize.hpp>

namespace llarp::routing
{
  namespace
  {
    template <size_t N, typename Msg>
    bool
    sign_msg(const Msg& msg, const llarp::SecretKey& sk, Signature& sig)
    {
      std::array<byte_t, N> tmp;
      auto storage = std::span<byte_t>{tmp};
      auto buf = storage;
      try
      {
        serialize::Encode(buf, msg);
      }
      catch (const std::exception&)
      {
        return false;
      }
      return CryptoManager::instance()->sign(sig, sk, llarp::span_consumed(storage, buf));
    }

    template <size_t N, typename Msg>
    bool
    verify_msg(const Msg& msg, const llarp::PubKey& pk, const Signature& sig)
    {
      Msg copy = msg;
      copy.Z.Zero();
      std::array<byte_t, N> tmp;
      auto storage = std::span<byte_t>{tmp};
      auto buf = storage;
      try
      {
        serialize::Encode(buf, copy);
      }
      catch (const std::exception&)
      {
        return false;
      }
      return CryptoManager::instance()->verify(pk, llarp::span_consumed(storage, buf), sig);
    }
  }  // namespace

  bool
  ObtainExitMessage::Sign(const llarp::SecretKey& sk)
  {
    I = seckey_topublic(sk);
    Z.Zero();
    return sign_msg<1024>(*this, sk, Z);
  }

  bool
  ObtainExitMessage::Verify() const
  {
    return verify_msg<1024>(*this, I, Z);
  }

  runtime::Task<bool>
  ObtainExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleObtainExitMessage(*this, r);
  }

  bool
  GrantExitMessage::Verify(const llarp::PubKey& pk) const
  {
    return verify_msg<512>(*this, pk, Z);
  }

  bool
  GrantExitMessage::Sign(const llarp::SecretKey& sk)
  {
    Z.Zero();
    Randomize(Y);
    return sign_msg<512>(*this, sk, Z);
  }

  runtime::Task<bool>
  GrantExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleGrantExitMessage(*this, r);
  }

  bool
  RejectExitMessage::Sign(const llarp::SecretKey& sk)
  {
    Z.Zero();
    Randomize(Y);
    return sign_msg<512>(*this, sk, Z);
  }

  bool
  RejectExitMessage::Verify(const llarp::PubKey& pk) const
  {
    return verify_msg<512>(*this, pk, Z);
  }

  runtime::Task<bool>
  RejectExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleRejectExitMessage(*this, r);
  }

  bool
  UpdateExitMessage::Verify(const llarp::PubKey& pk) const
  {
    return verify_msg<512>(*this, pk, Z);
  }

  bool
  UpdateExitMessage::Sign(const llarp::SecretKey& sk)
  {
    Z.Zero();
    Randomize(Y);
    return sign_msg<512>(*this, sk, Z);
  }

  runtime::Task<bool>
  UpdateExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleUpdateExitMessage(*this, r);
  }

  runtime::Task<bool>
  UpdateExitVerifyMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleUpdateExitVerifyMessage(*this, r);
  }

  bool
  CloseExitMessage::Verify(const llarp::PubKey& pk) const
  {
    return verify_msg<512>(*this, pk, Z);
  }

  bool
  CloseExitMessage::Sign(const llarp::SecretKey& sk)
  {
    Z.Zero();
    Randomize(Y);
    return sign_msg<512>(*this, sk, Z);
  }

  runtime::Task<bool>
  CloseExitMessage::HandleMessage(IMessageHandler* h, AbstractRouter* r) const
  {
    co_return co_await h->HandleCloseExitMessage(*this, r);
  }
}  // namespace llarp::routing
