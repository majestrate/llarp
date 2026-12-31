#include <llarp/util/alloc.h>
#include <llarp/service/outbound_intro_lookup.hpp>

#include <llarp/path/path.hpp>
#include <llarp/service/endpoint.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
#include <llarp/service/endpoint_util.hpp>
#include <llarp/service/hidden_service_address_lookup.hpp>
#include <llarp/util/logging.hpp>

#include <memory>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  void
  OutboundIntroLookup::Update(
      Endpoint& endpoint,
      const dht::Key_t& location,
      const Address& addr,
      llarp_time_t now,
      bool markedBad,
      std::string_view ownerName,
      const KeepAliveFn& keepAlive,
      OnResultFn onResult)
  {
    if (updating or markedBad or now < lastUpdateAt + UpdateInterval)
      return;
    log::info(logcat, "{} updating introset", ownerName);
    lastUpdateAt = now;
    // Use the parent endpoint's paths because outbound context does not implement
    // path::PathSet::HandleGotIntroMessage.
    const auto paths = GetManyPathsWithUniqueEndpoints(&endpoint.Paths(), 2, location);
    uint64_t relayOrder = 0;
    auto& epActor = endpoint.actor();
    auto epRef = endpoint.GetSelf();
    for (const auto& path : paths)
    {
      auto* job = new HiddenServiceAddressLookup(
          &endpoint,
          location,
          PubKey{addr.as_array()},
          path->Endpoint(),
          relayOrder,
          endpoint.GenTXID(),
          (UpdateInterval / 2) + (2 * path->intro.latency) + IntrosetLookupGraceInterval);
      ++relayOrder;
      updating = true;
      auto self = keepAlive();
      epActor.dispatch(
          [this,
           self = std::move(self),
           ep = epRef,
           &endpoint,
           &epActor,
           lookup = job,
           p = path,
           cb = onResult]() mutable -> runtime::Task<void> {
            (void)ep;
            auto res = co_await lookup->Run(std::move(p), endpoint.Router());
            co_await epActor.invoke([this, &res, &cb]() {
              if (not res)
              {
                updating = false;
                return;
              }
              cb(res->remote,
                 std::move(res->introset),
                 res->endpoint,
                 res->timeLeft,
                 res->relayOrder);
            });
          });
    }
  }

  void
  OutboundIntroLookup::OnComplete(bool found, uint64_t relayOrder, std::string_view ownerName)
  {
    updating = false;
    if (not found and relayOrder > 0)
    {
      ++fails;
      log::warning(logcat, "{} failed to look up introset, fails={}", ownerName, fails);
    }
  }

}  // namespace llarp::service
