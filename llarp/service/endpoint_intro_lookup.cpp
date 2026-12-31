#include <llarp/service/endpoint_intro_lookup.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/dht/messages/gotintro.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/service/endpoint_util.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/service/lookup.hpp>
#include <llarp/util/logging.hpp>

#include <set>
#include <utility>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  uint64_t
  IntroLookupState::GenTXID() const
  {
    uint64_t txid = randint();
    while (pendingLookups.find(txid) != pendingLookups.end())
      ++txid;
    return txid;
  }

  void
  IntroLookupState::PutLookup(IServiceLookup* lookup, uint64_t txid)
  {
    pendingLookups.emplace(txid, std::unique_ptr<IServiceLookup>(lookup));
  }

  void
  IntroLookupState::Expire(llarp_time_t now)
  {
    EndpointUtil::ExpirePendingTx(now, pendingLookups);
  }

  void
  IntroLookupState::Decay(llarp_time_t now)
  {
    introsetLookupFilter.Decay(now);
  }

  void
  IntroLookupState::Clear()
  {
    pendingLookups.clear();
  }

  bool
  IntroLookupState::InsertFilter(const Address& addr)
  {
    return introsetLookupFilter.Insert(addr);
  }

  void
  IntroLookupState::RemoveFilter(const Address& addr)
  {
    introsetLookupFilter.Remove(addr);
  }

  bool
  IntroLookupState::HandleGotIntro(
      const std::shared_ptr<const dht::GotIntroMessage>& msg,
      llarp_time_t now,
      std::string_view endpointName)
  {
    std::set<EncryptedIntroSet> remote;
    for (const auto& introset : msg->found)
    {
      if (not introset.Verify(now))
      {
        log::error(logcat, "{} got invalid introset", endpointName);
        return false;
      }
      remote.insert(introset);
    }
    auto itr = pendingLookups.find(msg->txid);
    if (itr == pendingLookups.end())
    {
      log::warning(
          logcat,
          "invalid lookup response for hidden service endpoint {} txid={}",
          endpointName,
          msg->txid);
      return true;
    }
    std::unique_ptr<IServiceLookup> lookup = std::move(itr->second);
    pendingLookups.erase(itr);
    lookup->HandleIntrosetResponse(remote);
    return true;
  }

  bool
  IntroLookupState::HandleGotName(const std::shared_ptr<const dht::GotNameMessage>& msg)
  {
    auto itr = pendingLookups.find(msg->TxID);
    if (itr == pendingLookups.end())
      return false;

    const auto maybe = msg->result.Decrypt(itr->second->name);
    // Extract and erase before informing result so resumed coroutines see clean state.
    auto lookup = std::move(itr->second);
    pendingLookups.erase(itr);
    lookup->HandleNameResponse(maybe);
    return true;
  }

}  // namespace llarp::service
