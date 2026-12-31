#include <llarp/util/alloc.h>
#include <llarp/util/logging.hpp>
#include <llarp/service/hidden_service_address_lookup.hpp>

#include <llarp/dht/messages/findintro.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/service/endpoint.hpp>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("service");

  HiddenServiceAddressLookup::HiddenServiceAddressLookup(
      Endpoint* p,
      const dht::Key_t& l,
      const PubKey& k,
      const RouterID& ep,
      uint64_t order,
      uint64_t tx,
      llarp_time_t timeout)
      : IServiceLookup(p, p->actor(), tx, "HSLookup", timeout)
      , rootkey(k)
      , relayOrder(order)
      , location(l)
  {
    endpoint = ep;
  }

  runtime::Task<std::optional<HSLookupResult>>
  HiddenServiceAddressLookup::Run(path::Path_ptr path, AbstractRouter* r)
  {
    auto wait = WaitForResponse();
    const PubKey key = rootkey;
    const Address remote{key};
    const RouterID asked = endpoint;
    const uint64_t order = relayOrder;
    const llarp_time_t created = m_created;
    const llarp_time_t timeout = m_timeout;

    if (not co_await SendRequestViaPath(std::move(path), r))
      co_return std::nullopt;

    auto resp = co_await std::move(wait);
    const auto& results = std::get<std::set<EncryptedIntroSet>>(resp);
    std::optional<IntroSet> found;
    if (not results.empty())
    {
      EncryptedIntroSet selected;
      for (const auto& introset : results)
      {
        if (selected.OtherIsNewer(introset))
          selected = introset;
      }
      if (const auto maybe = selected.MaybeDecrypt(key))
      {
        log::info(logcat, "found result for {}", remote.ToString());
        found = *maybe;
      }
    }
    co_return HSLookupResult{
        remote, std::move(found), asked, ComputeTimeLeft(created, timeout, time_now_ms()), order};
  }

  std::shared_ptr<routing::IMessage>
  HiddenServiceAddressLookup::BuildRequestMessage()
  {
    auto msg = std::make_shared<routing::DHTMessage>();
    msg->M.emplace_back(std::make_unique<dht::FindIntroMessage>(txid, location, relayOrder));
    return msg;
  }

  bool
  HiddenServiceAddressLookup::IsFor(EndpointBase::AddressVariant_t addr) const
  {
    if (const auto* ptr = std::get_if<Address>(&addr))
    {
      return Address{rootkey} == *ptr;
    }
    return false;
  }

}  // namespace llarp::service
