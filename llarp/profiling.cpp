#include <llarp/util/alloc.h>
#include <llarp/profiling.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>

#include <algorithm>
#include <ranges>
#include <tuple>
#include <utility>

namespace llarp
{
  static auto logcat = log::Cat("profiling");

  PairKey::PairKey(RouterID from_, RouterID to_) : from{std::move(from_)}, to{std::move(to_)}
  {}

  bool
  PairKey::operator<(const PairKey& other) const
  {
    return std::tie(from, to) < std::tie(other.from, other.to);
  }

  RemotePairKey::RemotePairKey(RouterID answerer_, RouterID from_, RouterID to_)
      : answerer{std::move(answerer_)}, from{std::move(from_)}, to{std::move(to_)}
  {}

  bool
  RemotePairKey::operator<(const RemotePairKey& other) const
  {
    return std::tie(answerer, from, to) < std::tie(other.answerer, other.from, other.to);
  }

  HopStatsRecord::HopStatsRecord(
      RouterID from_,
      RouterID to_,
      uint64_t success,
      uint64_t fails,
      uint64_t timeouts,
      llarp_time_t updated)
      : from{std::move(from_)}
      , to{std::move(to_)}
      , successCount{success}
      , failCount{fails}
      , timeoutCount{timeouts}
      , lastUpdated{updated}
  {}

  void
  RouterProfile::Decay(llarp_time_t now)
  {
    connectGoodCount /= 2;
    connectTimeoutCount /= 2;
    pathSuccessCount /= 2;
    pathFailCount /= 2;
    pathTimeoutCount /= 2;
    lastDecay = now;
  }

  void
  RouterProfile::Tick(llarp_time_t now)
  {
    static constexpr auto updateInterval = 30s;
    if (lastDecay < now && now - lastDecay > updateInterval)
      Decay(now);
  }

  bool
  RouterProfile::Empty() const
  {
    return connectTimeoutCount == 0 and connectGoodCount == 0 and pathSuccessCount == 0
        and pathFailCount == 0 and pathTimeoutCount == 0;
  }

  bool
  RouterProfile::IsGood(uint64_t chances) const
  {
    if (connectTimeoutCount > chances)
      return connectTimeoutCount < connectGoodCount && (pathSuccessCount * chances) > pathFailCount;
    return (pathSuccessCount * chances) > pathFailCount;
  }

  static bool constexpr checkIsGood(uint64_t fails, uint64_t success, uint64_t chances)
  {
    if (fails > 0 && (fails + success) >= chances)
      return (success / fails) > 1;
    if (success == 0)
      return fails < chances;
    return true;
  }

  bool
  RouterProfile::IsGoodForConnect(uint64_t chances) const
  {
    return checkIsGood(connectTimeoutCount, connectGoodCount, chances);
  }

  bool
  RouterProfile::IsGoodForPath(uint64_t chances) const
  {
    if (pathTimeoutCount > chances)
      return false;
    return checkIsGood(pathFailCount, pathSuccessCount, chances);
  }

  bool
  PairProfile::Empty() const
  {
    return successCount == 0 and failCount == 0 and timeoutCount == 0;
  }

  void
  PairProfile::Decay(llarp_time_t now)
  {
    successCount /= 2;
    failCount /= 2;
    timeoutCount /= 2;
    lastDecay = now;
  }

  void
  PairProfile::Tick(llarp_time_t now)
  {
    static constexpr auto updateInterval = 30s;
    if (lastDecay < now && now - lastDecay > updateInterval)
      Decay(now);
  }

  uint64_t
  PairProfile::Samples() const
  {
    return successCount + failCount + timeoutCount;
  }

  bool
  PairProfile::IsGood(uint64_t chances) const
  {
    if (timeoutCount > chances and successCount <= timeoutCount)
      return false;
    if (failCount > 0 and (failCount + successCount) >= chances)
      return successCount > failCount;
    if (successCount == 0)
      return failCount < chances;
    return true;
  }

  Profiling::Profiling(runtime::Actor& actor) : m_Actor{actor}, m_DisableProfiling(true)
  {}

  void
  Profiling::Disable()
  {
    m_DisableProfiling.store(true);
  }

  void
  Profiling::Enable()
  {
    m_DisableProfiling.store(false);
  }

  runtime::Actor&
  Profiling::Actor() noexcept
  {
    return m_Actor;
  }

  const runtime::Actor&
  Profiling::Actor() const noexcept
  {
    return m_Actor;
  }

  runtime::Task<bool>
  Profiling::IsBadForConnect(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      auto itr = m_Profiles.find(r);
      if (itr == m_Profiles.end())
        return false;
      return not itr->second.IsGoodForConnect(chances);
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  bool
  Profiling::EveryoneFailsOver(const RouterID& r) const
  {
    auto peers = FailedOverBy(r);
    const auto remote = RemoteFailedOverBy(r);
    peers.insert(remote.begin(), remote.end());
    return peers.size() >= DistinctFailOverThreshold;
  }

  bool
  Profiling::IsPeerExhausting(const RouterID& r) const
  {
    const auto localSuccess = SuccessPeers(r);
    const auto localFailed = FailedPeers(r);
    const auto exhausting = [](const std::set<RouterID>& success,
                               const std::set<RouterID>& failed) {
      return not success.empty() and success.size() <= SmallSuccessSet
          and failed.size() >= DistinctFailOverThreshold;
    };
    if (exhausting(localSuccess, localFailed))
      return true;
    // A self-report can corroborate exhaustion only after we have local pair data.
    if (localSuccess.empty() and localFailed.empty())
      return false;
    return exhausting(RemoteSuccessPeers(r, r), RemoteFailedPeers(r, r));
  }

  std::set<RouterID>
  Profiling::SuccessPeers(const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_Pairs)
    {
      if (key.from == r and profile.successCount > 0)
        peers.insert(key.to);
    }
    return peers;
  }

  std::set<RouterID>
  Profiling::FailedPeers(const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_Pairs)
    {
      if (key.from == r and (profile.failCount > 0 or profile.timeoutCount > 0))
        peers.insert(key.to);
    }
    return peers;
  }

  std::set<RouterID>
  Profiling::FailedOverBy(const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_Pairs)
    {
      if (key.to == r and (profile.failCount > 0 or profile.timeoutCount > 0))
        peers.insert(key.from);
    }
    return peers;
  }

  const PairProfile*
  Profiling::FindPair(const RouterID& from, const RouterID& to) const
  {
    auto itr = m_Pairs.find(PairKey{from, to});
    if (itr == m_Pairs.end())
      return nullptr;
    return &itr->second;
  }

  const PairProfile*
  Profiling::FindRemotePair(const RouterID& from, const RouterID& to) const
  {
    if (const auto* reportedByFrom = FindRemotePairFrom(from, from, to))
      return reportedByFrom;
    if (const auto* reportedByTo = FindRemotePairFrom(to, from, to))
      return reportedByTo;
    return nullptr;
  }

  const PairProfile*
  Profiling::FindRemotePairFrom(
      const RouterID& answerer, const RouterID& from, const RouterID& to) const
  {
    auto itr = m_RemotePairs.find(RemotePairKey{answerer, from, to});
    if (itr == m_RemotePairs.end())
      return nullptr;
    return &itr->second;
  }

  std::set<RouterID>
  Profiling::RemoteFailedOverBy(const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_RemotePairs)
    {
      if (key.answerer == r or key.answerer != key.from)
        continue;
      if (key.to == r and (profile.failCount > 0 or profile.timeoutCount > 0))
        peers.insert(key.from);
    }
    return peers;
  }

  std::set<RouterID>
  Profiling::RemoteSuccessPeers(const RouterID& answerer, const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_RemotePairs)
    {
      if (key.answerer == answerer and key.from == r and profile.successCount > 0)
        peers.insert(key.to);
    }
    return peers;
  }

  std::set<RouterID>
  Profiling::RemoteFailedPeers(const RouterID& answerer, const RouterID& r) const
  {
    std::set<RouterID> peers;
    for (const auto& [key, profile] : m_RemotePairs)
    {
      if (key.answerer == answerer and key.from == r
          and (profile.failCount > 0 or profile.timeoutCount > 0))
        peers.insert(key.to);
    }
    return peers;
  }

  bool
  Profiling::HasFreshRemoteStats(const RouterID& target) const
  {
    const auto now = llarp::time_now_ms();
    for (const auto& [key, profile] : m_RemotePairs)
    {
      if (key.answerer != target)
        continue;
      if (now < profile.lastUpdated or (now - profile.lastUpdated) < RemoteStatsTTL)
        return true;
    }
    return false;
  }

  bool
  Profiling::LocalHistoryThin(
      const RouterID& target, std::optional<RouterID> peer, uint64_t chances) const
  {
    if (peer)
    {
      const auto* outbound = FindPair(target, *peer);
      const auto* inbound = FindPair(*peer, target);
      const auto outboundSamples = outbound ? outbound->Samples() : 0;
      const auto inboundSamples = inbound ? inbound->Samples() : 0;
      return outboundSamples < chances or inboundSamples < chances;
    }
    bool sawPair = false;
    for (const auto& [key, profile] : m_Pairs)
    {
      if (key.from != target and key.to != target)
        continue;
      sawPair = true;
      if (profile.Samples() < chances)
        return true;
    }
    return not sawPair;
  }

  bool
  Profiling::PairIsBad(const PairKey& key, uint64_t chances) const
  {
    if (const auto* local = FindPair(key.from, key.to))
    {
      if (local->Samples() >= chances)
        return not local->IsGood(chances);
    }
    if (const auto* remote = FindRemotePair(key.from, key.to))
      return remote->Samples() >= chances and not remote->IsGood(chances);
    return false;
  }

  runtime::Task<bool>
  Profiling::IsBadForPath(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      if (EveryoneFailsOver(r))
        return true;
      if (static_cast<const Profiling*>(this)->IsPeerExhausting(r))
        return false;
      auto itr = m_Profiles.find(r);
      if (itr == m_Profiles.end())
        return false;
      return not itr->second.IsGoodForPath(chances);
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::IsBadForPathAfter(const RouterID& prev, const RouterID& next, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      if (EveryoneFailsOver(next))
        return true;
      if (PairIsBad(PairKey{prev, next}, chances))
        return true;
      if (static_cast<const Profiling*>(this)->IsPeerExhausting(prev))
      {
        auto success = SuccessPeers(prev);
        if (success.empty())
          success = RemoteSuccessPeers(prev, prev);
        if (success.count(next) == 0)
        {
          if (const auto* local = FindPair(prev, next))
          {
            if (local->failCount > 0 or local->timeoutCount > 0)
              return true;
          }
          if (const auto* remote = FindRemotePair(prev, next))
          {
            if (remote->failCount > 0 or remote->timeoutCount > 0)
              return true;
          }
        }
      }
      return false;
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::IsPeerExhausting(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] { return static_cast<const Profiling&>(*this).IsPeerExhausting(r); };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::IsBad(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      auto itr = m_Profiles.find(r);
      if (itr == m_Profiles.end())
        return false;
      return not itr->second.IsGood(chances);
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::ShouldPurge(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      if (static_cast<const Profiling*>(this)->IsPeerExhausting(r))
      {
        auto itr = m_Profiles.find(r);
        return itr != m_Profiles.end() and not itr->second.IsGoodForConnect(profiling_chances);
      }
      if (EveryoneFailsOver(r))
        return true;
      auto itr = m_Profiles.find(r);
      if (itr == m_Profiles.end())
        return false;
      return not itr->second.IsGoodForPath(profiling_chances)
          or not itr->second.IsGoodForConnect(profiling_chances);
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  void
  Profiling::DecayPairs(llarp_time_t now)
  {
    for (auto itr = m_Pairs.begin(); itr != m_Pairs.end();)
    {
      itr->second.Tick(now);
      if (itr->second.Empty())
        itr = m_Pairs.erase(itr);
      else
        ++itr;
    }
  }

  void
  Profiling::ExpireRemoteStats(llarp_time_t now)
  {
    for (auto itr = m_RemotePairs.begin(); itr != m_RemotePairs.end();)
    {
      if (now >= itr->second.lastUpdated and (now - itr->second.lastUpdated) >= RemoteStatsTTL)
        itr = m_RemotePairs.erase(itr);
      else
        ++itr;
    }
  }

  runtime::Task<void>
  Profiling::Tick()
  {
    co_await Tick(llarp::time_now_ms());
  }

  runtime::Task<void>
  Profiling::Tick(llarp_time_t now)
  {
    auto fn = [this, now] {
      for (auto itr = m_Profiles.begin(); itr != m_Profiles.end();)
      {
        itr->second.Tick(now);
        if (itr->second.Empty())
          itr = m_Profiles.erase(itr);
        else
          ++itr;
      }
      DecayPairs(now);
      ExpireRemoteStats(now);
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<size_t>
  Profiling::NumProfiles()
  {
    if (m_Actor.running())
      co_return co_await m_Actor.invoke([this] { return m_Profiles.size(); });
    co_return m_Profiles.size();
  }

  runtime::Task<size_t>
  Profiling::NumPairs()
  {
    if (m_Actor.running())
      co_return co_await m_Actor.invoke([this] { return m_Pairs.size(); });
    co_return m_Pairs.size();
  }

  RouterProfile&
  Profiling::ProfileFor(const RouterID& r)
  {
    auto& profile = m_Profiles[r];
    if (profile.lastDecay == 0s)
      profile.lastDecay = llarp::time_now_ms();
    return profile;
  }

  PairProfile&
  Profiling::PairFor(const RouterID& from, const RouterID& to)
  {
    auto& profile = m_Pairs[PairKey{from, to}];
    if (profile.lastDecay == 0s)
      profile.lastDecay = llarp::time_now_ms();
    return profile;
  }

  runtime::Task<void>
  Profiling::MarkConnectTimeout(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      auto& profile = ProfileFor(r);
      profile.connectTimeoutCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkConnectSuccess(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      auto& profile = ProfileFor(r);
      profile.connectGoodCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::ClearProfile(const RouterID& r)
  {
    auto fn = [&] {
      m_Profiles.erase(r);
      for (auto itr = m_Pairs.begin(); itr != m_Pairs.end();)
      {
        if (itr->first.from == r or itr->first.to == r)
          itr = m_Pairs.erase(itr);
        else
          ++itr;
      }
      for (auto itr = m_RemotePairs.begin(); itr != m_RemotePairs.end();)
      {
        if (itr->first.answerer == r or itr->first.from == r or itr->first.to == r)
          itr = m_RemotePairs.erase(itr);
        else
          ++itr;
      }
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkHopFail(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      auto& profile = ProfileFor(r);
      profile.pathFailCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPairSuccess(const RouterID& from, const RouterID& to)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (from == to)
      co_return;
    auto fn = [&] {
      auto& profile = PairFor(from, to);
      profile.failCount /= 2;
      if (profile.timeoutCount > 0)
        profile.timeoutCount -= 1;
      profile.successCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPairFail(const RouterID& from, const RouterID& to)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (from == to)
      co_return;
    auto fn = [&] {
      auto& profile = PairFor(from, to);
      profile.failCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPairTimeout(const RouterID& from, const RouterID& to)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (from == to)
      co_return;
    auto fn = [&] {
      auto& profile = PairFor(from, to);
      profile.timeoutCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPathFail(path::Path& p)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      const auto now = llarp::time_now_ms();
      for (size_t idx = 0; idx + 1 < p.hops.size(); ++idx)
      {
        auto& profile = PairFor(p.hops[idx].rc.pubkey, p.hops[idx + 1].rc.pubkey);
        profile.failCount += 1;
        profile.lastUpdated = now;
      }
      for (size_t idx = 1; idx < p.hops.size(); ++idx)
      {
        auto& profile = ProfileFor(p.hops[idx].rc.pubkey);
        profile.pathFailCount += 1;
        profile.lastUpdated = now;
      }
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPathTimeout(path::Path& p)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      const auto now = llarp::time_now_ms();
      for (size_t idx = 0; idx + 1 < p.hops.size(); ++idx)
      {
        auto& profile = PairFor(p.hops[idx].rc.pubkey, p.hops[idx + 1].rc.pubkey);
        profile.timeoutCount += 1;
        profile.lastUpdated = now;
      }
      for (size_t idx = 1; idx < p.hops.size(); ++idx)
      {
        auto& profile = ProfileFor(p.hops[idx].rc.pubkey);
        profile.pathTimeoutCount += 1;
        profile.lastUpdated = now;
      }
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPathSuccess(path::Path& p)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      const auto now = llarp::time_now_ms();
      for (size_t idx = 0; idx + 1 < p.hops.size(); ++idx)
      {
        auto& profile = PairFor(p.hops[idx].rc.pubkey, p.hops[idx + 1].rc.pubkey);
        profile.failCount /= 2;
        if (profile.timeoutCount > 0)
          profile.timeoutCount -= 1;
        profile.successCount += 1;
        profile.lastUpdated = now;
      }
      bool first = true;
      for (const auto& hop : p.hops)
      {
        if (first)
        {
          first = false;
          continue;
        }
        auto& profile = ProfileFor(hop.rc.pubkey);
        profile.pathFailCount /= 2;
        profile.pathTimeoutCount = profile.pathTimeoutCount > 0 ? profile.pathTimeoutCount - 1 : 0;
        profile.pathSuccessCount += 1;
        profile.lastUpdated = now;
      }
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<void>
  Profiling::MarkPathHealthy(path::Path& p)
  {
    if (m_DisableProfiling.load())
      co_return;
    auto fn = [&] {
      const auto now = llarp::time_now_ms();
      for (size_t idx = 0; idx + 1 < p.hops.size(); ++idx)
      {
        auto& profile = PairFor(p.hops[idx].rc.pubkey, p.hops[idx + 1].rc.pubkey);
        profile.successCount += 1;
        profile.lastUpdated = now;
      }
      for (size_t idx = 1; idx < p.hops.size(); ++idx)
      {
        auto& profile = ProfileFor(p.hops[idx].rc.pubkey);
        profile.pathSuccessCount += 1;
        profile.lastUpdated = now;
      }
    };
    if (m_Actor.running())
      co_await m_Actor.invoke(fn);
    else
      fn();
  }

  runtime::Task<std::vector<HopStatsRecord>>
  Profiling::GetHopStats(std::optional<RouterID> peer)
  {
    if (m_DisableProfiling.load())
      co_return std::vector<HopStatsRecord>{};
    auto fn = [&] {
      std::vector<std::pair<llarp_time_t, HopStatsRecord>> ranked;
      ranked.reserve(m_Pairs.size());
      for (const auto& [key, profile] : m_Pairs)
      {
        if (peer and key.from != *peer and key.to != *peer)
          continue;
        ranked.emplace_back(
            profile.lastUpdated,
            HopStatsRecord{
                key.from,
                key.to,
                profile.successCount,
                profile.failCount,
                profile.timeoutCount,
                profile.lastUpdated});
      }
      std::ranges::sort(
          ranked, [](const auto& left, const auto& right) { return left.first > right.first; });
      if (ranked.size() > HopStatsReplyCap)
        ranked.resize(HopStatsReplyCap);
      std::vector<HopStatsRecord> out;
      out.reserve(ranked.size());
      for (auto& item : ranked)
        out.emplace_back(std::move(item.second));
      return out;
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::ApplyRemoteHopStats(const RouterID& from, std::vector<HopStatsRecord> records)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      ExpireRemoteStats(llarp::time_now_ms());
      const auto now = llarp::time_now_ms();
      bool accepted = false;
      for (const auto& record : records)
      {
        if (record.from == record.to or (record.from != from and record.to != from))
          continue;
        auto& profile = m_RemotePairs[RemotePairKey{from, record.from, record.to}];
        profile.successCount = record.successCount;
        profile.failCount = record.failCount;
        profile.timeoutCount = record.timeoutCount;
        profile.lastUpdated = now;
        profile.lastDecay = now;
        accepted = true;
      }
      return accepted;
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<bool>
  Profiling::ShouldQueryHopStats(const RouterID& target, std::optional<RouterID> peer)
  {
    if (m_DisableProfiling.load())
      co_return false;
    auto fn = [&] {
      ExpireRemoteStats(llarp::time_now_ms());
      if (HasFreshRemoteStats(target))
        return false;
      if (LocalHistoryThin(target, peer, profiling_chances))
        return true;
      if (FailedOverBy(target).size() + 1 >= DistinctFailOverThreshold)
        return true;
      return static_cast<const Profiling*>(this)->IsPeerExhausting(target);
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  std::optional<std::vector<byte_t>>
  Profiling::EncodeNow() const
  {
    std::vector<byte_t> buf;
    buf.resize(
        (m_Profiles.size() * (RouterProfile::MaxSize + 32 + 8))
        + (m_Pairs.size() * PairProfile::MaxSize) + 32);
    auto storage = std::span<byte_t>{buf};
    auto out = storage;
    try
    {
      serialize::Encode(out, *this);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "Failed to encode profiling data: {}", e.what());
      return std::nullopt;
    }
    buf.resize(llarp::span_consumed(storage, out).size());
    return buf;
  }

  bool
  Profiling::SaveNow(const fs::path fpath)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      return true;
    }
    const auto encoded = EncodeNow();
    if (not encoded)
      return false;

    try
    {
      util::dump_file(fpath, encoded->data(), encoded->size());
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "Failed to save profiling data to {}: {}", fpath, e.what());
      return false;
    }

    m_LastSave = llarp::time_now_ms();
    return true;
  }

  bool
  Profiling::LoadNow(const fs::path fname)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      return true;
    }
    try
    {
      std::string data = util::slurp_file(fname);
      auto view =
          std::span<const byte_t>{reinterpret_cast<const byte_t*>(data.data()), data.size()};
      serialize::Decode(view, *this);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
      return false;
    }
    const auto now = llarp::time_now_ms();
    for (auto& [id, profile] : m_Profiles)
    {
      if (profile.lastDecay == 0s)
        profile.lastDecay = now;
    }
    for (auto& [key, profile] : m_Pairs)
    {
      if (profile.lastDecay == 0s)
        profile.lastDecay = now;
    }
    m_LastSave = now;
    return true;
  }

  runtime::Task<std::optional<std::vector<byte_t>>>
  Profiling::EncodeForSave()
  {
    auto fn = [this]() -> std::optional<std::vector<byte_t>> {
      if (m_DisableProfiling.load())
      {
        m_LastSave = llarp::time_now_ms();
        return std::vector<byte_t>{};
      }
      return EncodeNow();
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  runtime::Task<void>
  Profiling::MarkSaved()
  {
    auto fn = [this] {
      m_LastSave = llarp::time_now_ms();
      m_SaveInFlight.store(false);
    };
    if (m_Actor.running())
    {
      co_await m_Actor.invoke(fn);
      m_SaveInFlight.store(false);
    }
    else
      fn();
  }

  runtime::Task<bool>
  Profiling::Save(const fs::path fpath, runtime::Actor& diskActor)
  {
    struct SaveGuard
    {
      std::atomic<bool>* flag;

      explicit SaveGuard(std::atomic<bool>& f) noexcept : flag{&f}
      {}
      SaveGuard(const SaveGuard&) = delete;
      SaveGuard&
      operator=(const SaveGuard&) = delete;
      SaveGuard(SaveGuard&&) = delete;
      SaveGuard&
      operator=(SaveGuard&&) = delete;
      ~SaveGuard() noexcept
      {
        flag->store(false);
      }
    };
    SaveGuard guard{m_SaveInFlight};

    const auto encoded = co_await EncodeForSave();
    if (not encoded)
      co_return false;
    if (encoded->empty())
      co_return true;
    const bool wrote = co_await diskActor.invoke([&fpath, &encoded] {
      try
      {
        util::dump_file(fpath, encoded->data(), encoded->size());
      }
      catch (const std::exception& e)
      {
        log::warning(logcat, "Failed to save profiling data to {}: {}", fpath, e.what());
        return false;
      }
      return true;
    });
    if (not wrote)
      co_return false;
    co_await MarkSaved();
    co_return true;
  }

  runtime::Task<bool>
  Profiling::Load(const fs::path fname)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      co_return true;
    }
    std::string data;
    try
    {
      data = util::slurp_file(fname);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
      co_return false;
    }
    auto fn = [&] {
      try
      {
        auto view =
            std::span<const byte_t>{reinterpret_cast<const byte_t*>(data.data()), data.size()};
        serialize::Decode(view, *this);
      }
      catch (const std::exception& e)
      {
        log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
        return false;
      }
      const auto now = llarp::time_now_ms();
      for (auto& [id, profile] : m_Profiles)
      {
        if (profile.lastDecay == 0s)
          profile.lastDecay = now;
      }
      for (auto& [key, profile] : m_Pairs)
      {
        if (profile.lastDecay == 0s)
          profile.lastDecay = now;
      }
      m_LastSave = now;
      return true;
    };
    if (m_Actor.running())
      co_return co_await m_Actor.invoke(fn);
    co_return fn();
  }

  bool
  Profiling::ShouldSave(llarp_time_t now) const
  {
    if (m_SaveInFlight.load())
      return false;
    const llarp_time_t lastAttempt{m_LastSaveAttempt.load(std::memory_order_acquire)};
    if (lastAttempt != 0s and now >= lastAttempt and now - lastAttempt < SaveRetryBackoff)
      return false;
    auto dlt = now - m_LastSave;
    return dlt > SaveInterval;
  }

  bool
  Profiling::BeginSave(llarp_time_t now)
  {
    if (not ShouldSave(now))
      return false;
    bool expected = false;
    if (not m_SaveInFlight.compare_exchange_strong(expected, true))
      return false;
    m_LastSaveAttempt.store(now.count(), std::memory_order_release);
    return true;
  }
}  // namespace llarp
