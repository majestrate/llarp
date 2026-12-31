#include <llarp/util/alloc.h>
#include <llarp/service/outbound_intro_selector.hpp>

#include <llarp/crypto/crypto.hpp>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <random>
#include <utility>
#include <vector>

namespace llarp::service
{
  OutboundIntroSelector::OutboundIntroSelector(
      const IntroSet& introSet, size_t initialIndex, llarp_time_t now)
      : currentIntroSet{introSet}, lastShift{now}
  {
    assert(not introSet.intros.empty());
    auto it = introSet.intros.begin();
    if (introSet.intros.size() > 1)
      it += static_cast<std::ptrdiff_t>(initialIndex % introSet.intros.size());
    nextIntro = *it;
  }

  void
  OutboundIntroSelector::PruneBadIntros(llarp_time_t now)
  {
    std::erase_if(badIntros, [now](const auto& kv) { return kv.second.expiresAt <= now; });
  }

  void
  OutboundIntroSelector::MarkIntroBad(const Introduction& marked, llarp_time_t now)
  {
    if (marked.router.IsZero())
      return;
    PruneBadIntros(now);
    auto& entry = badIntros[marked];
    entry.strikes = std::min<uint32_t>(entry.strikes + 1, 8);
    const auto ttl = std::min(BadIntroMaxTTL, BadIntroBaseTTL * entry.strikes);
    entry.expiresAt = now + ttl;
  }

  bool
  OutboundIntroSelector::IsIntroBad(const Introduction& intro, llarp_time_t now) const
  {
    if (const auto itr = badIntros.find(intro); itr != badIntros.end())
      return now < itr->second.expiresAt;
    return false;
  }

  std::optional<Introduction>
  OutboundIntroSelector::SelectDiverseIntro(
      const RouterID& avoidRouter,
      llarp_time_t now,
      bool preferSameRouter,
      const Introduction& remoteIntro,
      const std::set<RouterID>& blacklist) const
  {
    std::vector<Introduction> healthyOther;
    std::vector<Introduction> healthyAny;
    std::vector<std::pair<uint32_t, Introduction>> penalizedOther;
    std::vector<std::pair<uint32_t, Introduction>> penalizedAny;
    Introduction renewedSame{};

    for (const auto& intro : currentIntroSet.intros)
    {
      if (intro.router.IsZero() or intro.ExpiresSoon(now))
        continue;
      if (blacklist.count(intro.router) != 0)
        continue;

      const auto badItr = badIntros.find(intro);
      const bool isBad = (badItr != badIntros.end() and now < badItr->second.expiresAt);
      const bool avoided = (not avoidRouter.IsZero() and intro.router == avoidRouter);

      if (not isBad)
      {
        if (preferSameRouter and not remoteIntro.router.IsZero() and not avoided
            and intro.router == remoteIntro.router and intro.expiresAt > nextIntro.expiresAt
            and intro.expiresAt > renewedSame.expiresAt)
        {
          renewedSame = intro;
        }
        if (not avoided)
          healthyOther.push_back(intro);
        healthyAny.push_back(intro);
      }
      else
      {
        const uint32_t strikes = badItr->second.strikes;
        if (not avoided)
          penalizedOther.emplace_back(strikes, intro);
        penalizedAny.emplace_back(strikes, intro);
      }
    }

    if (not renewedSame.router.IsZero())
      return renewedSame;

    auto pickRandom = [](const std::vector<Introduction>& pool) -> std::optional<Introduction> {
      if (pool.empty())
        return std::nullopt;
      if (pool.size() == 1)
        return pool.front();
      CSRNG rng{};
      const size_t idx = std::uniform_int_distribution<size_t>{0, pool.size() - 1}(rng);
      return pool[idx];
    };

    if (not healthyOther.empty())
      return pickRandom(healthyOther);
    if (not healthyAny.empty())
      return pickRandom(healthyAny);

    auto pickLeastPenalized =
        [&pickRandom](const std::vector<std::pair<uint32_t, Introduction>>& pool)
        -> std::optional<Introduction> {
      if (pool.empty())
        return std::nullopt;
      uint32_t minStrikes = pool.front().first;
      for (const auto& [s, _] : pool)
        minStrikes = std::min(minStrikes, s);
      std::vector<Introduction> best;
      for (const auto& [s, intro] : pool)
      {
        if (s == minStrikes)
          best.push_back(intro);
      }
      return pickRandom(best);
    };

    if (auto fallback = pickLeastPenalized(penalizedOther))
      return fallback;
    return pickLeastPenalized(penalizedAny);
  }

  bool
  OutboundIntroSelector::ShiftIntroRouter(
      const RouterID& avoidRouter,
      llarp_time_t now,
      const Introduction& remoteIntro,
      const std::set<RouterID>& blacklist)
  {
    PruneBadIntros(now);
    const auto selected =
        SelectDiverseIntro(avoidRouter, now, /*preferSameRouter=*/false, remoteIntro, blacklist);
    if (not selected or selected->router.IsZero() or selected->ExpiresSoon(now))
      return false;
    nextIntro = *selected;
    lastShift = now;
    return true;
  }

  OutboundIntroSelector::ShiftResult
  OutboundIntroSelector::ShiftIntroduction(
      llarp_time_t now,
      llarp_time_t shiftTimeout,
      const Introduction& remoteIntro,
      const std::set<RouterID>& blacklist)
  {
    ShiftResult res{};
    if (abs(now - lastShift) < shiftTimeout)
      return res;
    PruneBadIntros(now);

    const bool currentBad = IsIntroBad(remoteIntro, now);
    const RouterID avoidRouter = currentBad ? remoteIntro.router : RouterID{};
    const auto selected = SelectDiverseIntro(
        avoidRouter, now, /*preferSameRouter=*/not currentBad, remoteIntro, blacklist);
    if (not selected or selected->router.IsZero())
      return res;

    res.changed = (*selected != nextIntro or (currentBad and *selected != remoteIntro));
    res.shifted = (selected->router != nextIntro.router);
    nextIntro = *selected;
    if (res.shifted)
      lastShift = now;
    res.selectedRouter = nextIntro.router;
    return res;
  }

  OutboundIntroSelector::UpdateOutcome
  OutboundIntroSelector::ApplyIntroSetUpdate(
      const IntroSet& foundIntro,
      llarp_time_t now,
      const Introduction& remoteIntro,
      const std::set<RouterID>& blacklist)
  {
    if (foundIntro.timestampSignedAt == 0s)
      return UpdateOutcome::IgnoredZeroTimestamp;
    if (currentIntroSet.timestampSignedAt > foundIntro.timestampSignedAt)
      return UpdateOutcome::IgnoredStale;
    if (foundIntro.IsExpired(now))
      return UpdateOutcome::IgnoredExpired;

    currentIntroSet = foundIntro;
    PruneBadIntros(now);
    // Preserve our current intro router when it still has a healthy, non-penalized intro in
    // the refreshed IntroSet so concurrent clients do not herd onto a single newest intro.
    const RouterID preferredRouter =
        not remoteIntro.router.IsZero() ? remoteIntro.router : nextIntro.router;
    Introduction kept{};
    if (not preferredRouter.IsZero() and blacklist.count(preferredRouter) == 0)
    {
      for (const auto& intro : currentIntroSet.intros)
      {
        if (intro.router == preferredRouter and not intro.ExpiresSoon(now)
            and not IsIntroBad(intro, now) and intro.expiresAt > kept.expiresAt)
        {
          kept = intro;
        }
      }
    }
    if (not kept.router.IsZero())
      nextIntro = kept;
    else
      ShiftIntroRouter(RouterID{}, now, remoteIntro, blacklist);
    return UpdateOutcome::Applied;
  }

  std::optional<Introduction>
  OutboundIntroSelector::FindIntroForRouter(const RouterID& router) const
  {
    for (const auto& intro : currentIntroSet.intros)
    {
      if (intro.router == router)
        return intro;
    }
    return std::nullopt;
  }

  std::optional<Introduction>
  OutboundIntroSelector::FindAlternateIntroForRouter(
      const RouterID& router, const Introduction& exclude, llarp_time_t now) const
  {
    for (const auto& intro : currentIntroSet.intros)
    {
      if (intro.router == router and intro != exclude and not intro.ExpiresSoon(now))
        return intro;
    }
    return std::nullopt;
  }

}  // namespace llarp::service
