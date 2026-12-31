#include <llarp/util/alloc.h>
#include <llarp/messages/link_intro.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/link/server.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/logging.hpp>

namespace llarp
{
  static auto logcat = log::Cat("link-layer");

  runtime::Task<bool>
  LinkIntroMessage::HandleMessage(AbstractRouter* /*router*/)
  {
    co_return session != nullptr and co_await session->HandleLIM(*this);
  }

  void
  LinkIntroMessage::Clear()
  {
    P = 0;
    N.Zero();
    rc.Clear();
    Z.Zero();
    version = 0;
  }

  runtime::Task<bool>
  LinkIntroMessage::Sign(ILinkEventHandler& events)
  {
    Z.Zero();
    std::array<byte_t, MaxSize> tmp;
    auto buf_storage = std::span<byte_t>(tmp);
    auto buf = buf_storage;
    try
    {
      serialize::Encode(buf, *this);
    }
    catch (const std::exception&)
    {
      co_return false;
    }
    buf = llarp::span_consumed(buf_storage, buf);
    co_return co_await events.SignLinkBuffer(Z, buf);
  }

  runtime::Task<bool>
  LinkIntroMessage::Verify(runtime::Actor& worker) const
  {
    co_return co_await worker.invoke([this]() -> bool {
      LinkIntroMessage copy;
      copy = *this;
      copy.Z.Zero();
      std::array<byte_t, MaxSize> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      try
      {
        serialize::Encode(buf, copy);
      }
      catch (const std::exception&)
      {
        return false;
      }
      buf = llarp::span_consumed(buf_storage, buf);
      // outer signature
      if (!CryptoManager::instance()->verify(rc.pubkey, buf, Z))
      {
        log::error(logcat, "outer signature failure");
        return false;
      }
      // verify RC
      if (!rc.Verify(llarp::time_now_ms()))
      {
        log::error(logcat, "invalid RC in link intro");
        return false;
      }
      return true;
    });
  }

  LinkIntroMessage::LinkIntroMessage() : LinkMessageHeader()
  {}
  LinkIntroMessage::LinkIntroMessage(const LinkIntroMessage&) = default;
  LinkIntroMessage::LinkIntroMessage(LinkIntroMessage&&) noexcept = default;
  LinkIntroMessage&
  LinkIntroMessage::operator=(const LinkIntroMessage&) = default;
  LinkIntroMessage&
  LinkIntroMessage::operator=(LinkIntroMessage&&) noexcept = default;
  LinkIntroMessage::~LinkIntroMessage() = default;

  const char*
  LinkIntroMessage::Name() const
  {
    return "LinkIntro";
  }

  uint16_t
  LinkIntroMessage::Priority() const
  {
    return std::numeric_limits<uint16_t>::max();
  }

}  // namespace llarp
