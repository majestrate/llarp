#include <llarp/util/alloc.h>
#include <llarp/router_contact.hpp>
#include <llarp/constants/version.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/net/net.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/time.hpp>

#include <algorithm>
#include <fmt/ranges.h>

namespace llarp
{
  static auto logcat = log::Cat("RC");

  NetID&
  NetID::DefaultValue()
  {
    static NetID defaultID(reinterpret_cast<const byte_t*>(llarp::DEFAULT_NETID));
    return defaultID;
  }

  bool RouterContact::BlockBogons = true;

  /// 1 day rc lifespan
  constexpr auto rc_lifetime = 24h;
  /// an RC inserted long enough ago (4 hrs) is considered stale and is removed
  constexpr auto rc_stale_age = 4h;
  /// window of time in which a router wil try to update their RC before it is marked stale
  constexpr auto rc_update_window = 5min;
  /// update RCs shortly before they are about to expire
  constexpr auto rc_update_interval = rc_stale_age - rc_update_window;

  llarp_time_t RouterContact::Lifetime = rc_lifetime;
  llarp_time_t RouterContact::StaleInsertionAge = rc_stale_age;
  llarp_time_t RouterContact::UpdateInterval = rc_update_interval;

  /// how many rc lifetime intervals should we wait until purging an rc
  constexpr auto expiration_lifetime_generations = 10;
  /// the max age of an rc before we want to expire it
  constexpr auto rc_expire_age = rc_lifetime * expiration_lifetime_generations;

  NetID::NetID(const byte_t* val)
  {
    const size_t len = strnlen(reinterpret_cast<const char*>(val), size());
    std::ranges::copy(std::span{val, len}, begin());
  }

  NetID::NetID() : NetID(DefaultValue().data())
  {}

  bool
  NetID::operator==(const NetID& other) const
  {
    return ToString() == other.ToString();
  }

  std::string
  NetID::ToString() const
  {
    return {begin(), std::ranges::find(*this, '\0')};
  }

  std::string
  RouterContact::ToTXTRecord() const
  {
    std::string result;
    auto out = std::back_inserter(result);
    for (const auto& addr : addrs)
      fmt::format_to(out, "ai_addr={}:{}; ai_pk={}; ", addr.IP(), addr.port, addr.pubkey);
    fmt::format_to(out, "updated={}; onion_pk={}; ", last_updated.count(), enckey);
    if (routerVersion.has_value())
      fmt::format_to(out, "router_version={}; ", *routerVersion);
    return result;
  }

  bool
  RouterContact::FromOurNetwork() const
  {
    return netID == NetID::DefaultValue();
  }

  void
  RouterContact::Clear()
  {
    addrs.clear();
    signature.Zero();
    Zero(nickname);
    enckey.Zero();
    pubkey.Zero();
    routerVersion = std::nullopt;
    last_updated = 0s;
    srvRecords.clear();
    version = constants::proto_version;
  }

  bool
  RouterContact::IsPublicRouter() const
  {
    if (not routerVersion)
      return false;
    return !addrs.empty();
  }

  bool
  RouterContact::SupportsHopStats() const
  {
    if (not routerVersion)
      return false;
    const RouterVersion minVersion{HopStatsMinVersion, constants::proto_version};
    return not(*routerVersion < minVersion);
  }

  bool
  RouterContact::SupportsRelayECN() const
  {
    if (not routerVersion)
      return false;
    const RouterVersion minVersion{RelayECNMinVersion, constants::proto_version};
    return not(*routerVersion < minVersion);
  }

  bool
  RouterContact::HasNick() const
  {
    return nickname[0] != 0;
  }

  void
  RouterContact::SetNick(std::string_view nick)
  {
    Zero(nickname);
    std::ranges::copy(nick.substr(0, std::min(nick.size(), nickname.size())), nickname.begin());
  }

  bool
  RouterContact::IsExpired(llarp_time_t now) const
  {
    if (last_updated > now and last_updated - now > ClockSkew)
      return true;
    return Age(now) >= rc_expire_age;
  }

  llarp_time_t
  RouterContact::TimeUntilExpires(llarp_time_t now) const
  {
    if (last_updated > now and last_updated - now > ClockSkew)
      return 0s;
    const auto expiresAt = last_updated + Lifetime;
    return now < expiresAt ? expiresAt - now : 0s;
  }

  llarp_time_t
  RouterContact::Age(llarp_time_t now) const
  {
    return now > last_updated ? now - last_updated : 0s;
  }

  bool
  RouterContact::ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const
  {
    return TimeUntilExpires(now) <= dlt;
  }

  std::string
  RouterContact::Nick() const
  {
    auto term = std::ranges::find(nickname, '\0');
    return std::string(nickname.begin(), term);
  }

  bool
  RouterContact::Sign(const SecretKey& secretkey)
  {
    if (enckey.IsZero() or secretkey.IsZero())
    {
      log::error(logcat, "cannot sign RC with a zero key");
      return false;
    }
    for (const auto& addr : addrs)
    {
      if (addr.pubkey.IsZero())
      {
        log::error(logcat, "cannot sign RC with a zero address key");
        return false;
      }
    }
    pubkey = llarp::seckey_topublic(secretkey);
    std::array<byte_t, MAX_RC_SIZE> tmp{};
    std::span<byte_t> buf;
    signature.Zero();
    last_updated = time_now_ms();

    try
    {
      bt_dict_producer out{reinterpret_cast<char*>(tmp.data()), tmp.size()};
      serialize::BEncode::encode(out, *this);
      auto view = out.view();
      signed_bt_dict = std::string{view.data(), view.size()};
      buf = std::span<byte_t>{tmp.data(), view.size()};
    }
    catch (const std::exception&)
    {
      return false;
    }

    if (version == 0 or version == 1)
    {
      return CryptoManager::instance()->sign(signature, secretkey, buf);
    }

    return false;
  }

  bool
  RouterContact::Verify(llarp_time_t now, bool allowExpired) const
  {
    if (not pubkey.IsValidIdentity() or enckey.IsZero() or signature.IsZero())
    {
      log::error(logcat, "rejecting RC with invalid identity, zero key, or signature: {}", *this);
      return false;
    }
    for (const auto& addr : addrs)
    {
      if (addr.pubkey.IsZero())
      {
        log::error(logcat, "rejecting RC with zero address key: {}", *this);
        return false;
      }
    }

    if (netID != NetID::DefaultValue())
    {
      log::error(
          logcat, "netid mismatch: '{}' (theirs) != '{}' (ours)", netID, NetID::DefaultValue());
      return false;
    }

    if (last_updated > now and last_updated - now > ClockSkew)
    {
      log::error(logcat, "rejecting RC with timestamp too far in the future: {}", *this);
      return false;
    }

    if (IsExpired(now) and not allowExpired)
      return false;

    // TODO: make net* overridable
    const auto* net = net::Platform::Default_ptr();
    for (const auto& a : addrs)
    {
      if (net->IsBogon(a.ip) && BlockBogons)
      {
        log::error(logcat, "invalid address info: {}", a);
        return false;
      }
    }
    if (!VerifySignature())
    {
      log::error(logcat, "invalid signature: {}", *this);
      return false;
    }
    return true;
  }

  bool
  RouterContact::VerifySignature() const
  {
    if (version == 0)
    {
      RouterContact copy;
      copy = *this;
      copy.signature.Zero();
      std::array<byte_t, MAX_RC_SIZE> tmp;
      auto buf_storage = std::span<byte_t>(tmp);
      auto buf = buf_storage;
      try
      {
        serialize::Encode(buf, copy);
      }
      catch (const std::exception&)
      {
        log::error(logcat, "bencode failed");
        return false;
      }
      buf = llarp::span_consumed(buf_storage, buf);
      return CryptoManager::instance()->verify(pubkey, buf, signature);
    }
    /* else */
    if (version == 1)
    {
      auto buf = std::span<const byte_t>{
          reinterpret_cast<const byte_t*>(signed_bt_dict.data()), signed_bt_dict.size()};
      return CryptoManager::instance()->verify(pubkey, buf, signature);
    }

    return false;
  }

  static constexpr std::array obsolete_bootstraps = {
      "7a16ac0b85290bcf69b2f3b52456d7e989ac8913b4afbb980614e249a3723218"sv,
      "e6b3a6fe5e32c379b64212c72232d65b0b88ddf9bbaed4997409d329f8519e0b"sv,
  };

  bool
  RouterContact::IsObsoleteBootstrap() const
  {
    for (const auto& k : obsolete_bootstraps)
    {
      if (pubkey.ToHex() == k)
        return true;
    }
    return false;
  }

  bool
  RouterContact::Write(const fs::path& fname) const
  {
    std::array<byte_t, MAX_RC_SIZE> tmp;
    auto storage = std::span<byte_t>(tmp);
    auto buf = storage;
    try
    {
      serialize::Encode(buf, *this);
    }
    catch (const std::exception&)
    {
      return false;
    }
    try
    {
      util::dump_file(fname, tmp.data(), llarp::span_consumed(storage, buf).size());
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "Failed to write RC to {}: {}", fname, e.what());
      return false;
    }
    return true;
  }

  bool
  RouterContact::Read(const fs::path& fname)
  {
    std::array<byte_t, MAX_RC_SIZE> tmp{};
    size_t read_sz = 0;
    try
    {
      read_sz = util::slurp_file(fname, tmp.data(), tmp.size());
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "Failed to read RC from {}: {}", fname, e.what());
      return false;
    }
    try
    {
      auto buf = std::span<const byte_t>{tmp.data(), read_sz};
      serialize::Decode(buf, *this);
      return true;
    }
    catch (const std::exception& e)
    {
      log::error(logcat, "Failed to decode RC from {}: {}", fname, e.what());
      return false;
    }
  }

  std::string
  RouterContact::ToString() const
  {
    return fmt::format(
        "[RC k={} updated={} netid={} v={} ai={} e={} z={}]",
        pubkey.ToHex(),
        last_updated.count(),
        netID,
        version,
        fmt::format("{}", fmt::join(addrs, ",")),
        enckey.ToHex(),
        signature.ToHex());
  }

  std::string_view
  NetID::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  NetID::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  bool
  NetID::operator!=(const NetID& other) const
  {
    return !(*this == other);
  }

  RouterContact::RouterContact()
  {
    Clear();
  }

  bool
  RouterContact::operator==(const RouterContact& other) const
  {
    return addrs == other.addrs && enckey == other.enckey && pubkey == other.pubkey
        && signature == other.signature && nickname == other.nickname
        && last_updated == other.last_updated && netID == other.netID;
  }

  bool
  RouterContact::operator<(const RouterContact& other) const
  {
    return pubkey < other.pubkey;
  }

  bool
  RouterContact::operator!=(const RouterContact& other) const
  {
    return !(*this == other);
  }

  bool
  RouterContact::IsExit() const
  {
    return false;
  }

  bool
  RouterContact::OtherIsNewer(const RouterContact& other) const
  {
    return last_updated < other.last_updated;
  }

}  // namespace llarp
