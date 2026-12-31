#pragma once

#include <llarp/crypto/crypto.hpp>
#include <llarp/iwp/hasher.hpp>
#include <llarp/iwp/worker.hpp>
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

  /// Router that supplies a mock IWP hasher and a running IWP worker without bringing up links.
  class HasherRouter : public llarp::Router
  {
    std::unique_ptr<llarp::iwp::Hasher> m_Hasher = std::make_unique<MockHasher>();
    std::unique_ptr<llarp::iwp::Worker> m_Worker = [] {
      auto w = std::make_unique<llarp::iwp::Worker>();
      w->Start(1);
      return w;
    }();

   public:
    using llarp::Router::Router;

    ~HasherRouter() override
    {
      if (m_Worker)
        m_Worker->Stop();
    }

    const std::unique_ptr<llarp::iwp::Hasher>&
    linkHasher() override
    {
      return m_Hasher;
    }

    const std::unique_ptr<llarp::iwp::Worker>&
    linkWorker() const override
    {
      return m_Worker;
    }
  };
}  // namespace mocks
