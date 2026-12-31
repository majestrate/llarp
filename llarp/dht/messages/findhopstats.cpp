#include <llarp/util/alloc.h>
#include <llarp/dht/messages/findhopstats.hpp>

#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/util/logging.hpp>

namespace llarp::dht
{
  static auto logcat = log::Cat("dht");

  FindHopStatsMessage::FindHopStatsMessage(const Key_t& from) : IMessage(from)
  {}

  FindHopStatsMessage::FindHopStatsMessage(
      uint64_t id, std::optional<RouterID> target, std::optional<RouterID> filter)
      : IMessage({}), targetKey(std::move(target)), peer(std::move(filter)), txid(id)
  {}

  runtime::Task<bool>
  FindHopStatsMessage::HandleMessage(
      llarp_dht_context* ctx, std::vector<std::unique_ptr<IMessage>>& replies) const
  {
    auto& dht = *ctx->impl;
    auto* router = dht.GetRouter();
    if (not dht.AllowTransit())
    {
      log::warning(
          logcat, "Got hop stats lookup from {} when we are not allowing dht transit", From);
      co_return false;
    }

    const RouterID us{router->pubkey()};
    auto reply =
        std::make_unique<GotHopStatsMessage>(Key_t{us}, txid, us, std::vector<HopStatsRecord>{});
    if (not targetKey or *targetKey == us)
      reply->records = co_await router->routerProfiling().GetHopStats(peer);

    auto& workerActor = router->workerActor();
    auto& logicActor = router->logicActor();
    const bool signed_ok = co_await workerActor.invoke(logicActor, [router, &reply] {
      if (not reply->Sign(router->identity()))
      {
        log::warning(logcat, "failed to sign hop stats reply");
        return false;
      }
      return true;
    });
    if (not signed_ok)
      co_return false;
    replies.emplace_back(std::move(reply));
    co_return true;
  }
}  // namespace llarp::dht
