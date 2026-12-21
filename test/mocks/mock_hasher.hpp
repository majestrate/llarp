#pragma once

#include <llarp/crypto/crypto.hpp>
#include <llarp/iwp/hasher.hpp>
#include <llarp/router/router.hpp>
#include <llarp/util/types.hpp>

#include <memory>
#include <span>
#include <vector>

namespace mocks
{
  /// In-process IWP hasher for unit tests. Hashes on the caller instead of worker threads.
  class MockHasher : public llarp::iwp::Hasher
  {
   public:
    MockHasher() : llarp::iwp::Hasher{nullptr}
    {}

    llarp::runtime::Task<bool>
    async_verify_hash(const llarp::iwp::InboundMessage& msg) override
    {
      co_return msg.Verify();
    }

    llarp::runtime::Task<std::vector<llarp::iwp::OutboundMessage>>
    async_hash_many(std::vector<llarp::iwp::OutboundMessage> msgs) override
    {
      auto* crypto = llarp::CryptoManager::instance();
      for (auto& msg : msgs)
      {
        crypto->shorthash(msg.m_Digest, std::span<const byte_t>{msg.data(), msg.size()});
      }
      co_return msgs;
    }
  };

  /// Router that supplies a mock IWP hasher without bringing up links.
  class HasherRouter : public llarp::Router
  {
    std::unique_ptr<llarp::iwp::Hasher> m_Hasher = std::make_unique<MockHasher>();

   public:
    using llarp::Router::Router;

    const std::unique_ptr<llarp::iwp::Hasher>&
    linkHasher() override
    {
      return m_Hasher;
    }
  };
}  // namespace mocks
