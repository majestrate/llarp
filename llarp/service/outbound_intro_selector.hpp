#pragma once

#include <llarp/router_id.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/util/time.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <unordered_map>

namespace llarp::service
{
  /// Tracks the remote peer's current IntroSet, staged next Introduction,
  /// bad-intro penalties, and diversity-preserving intro selection.
  struct OutboundIntroSelector
  {
    struct BadIntroEntry
    {
      llarp_time_t expiresAt = 0s;
      uint32_t strikes = 0;
    };

    struct ShiftResult
    {
      bool changed = false;
      bool shifted = false;
      RouterID selectedRouter{};
    };

    enum class UpdateOutcome : uint8_t
    {
      Applied,
      IgnoredStale,
      IgnoredZeroTimestamp,
      IgnoredExpired,
    };

    static constexpr llarp_time_t BadIntroBaseTTL = 30s;
    static constexpr llarp_time_t BadIntroMaxTTL = 120s;

    IntroSet currentIntroSet;
    Introduction nextIntro{};
    std::unordered_map<Introduction, BadIntroEntry> badIntros;
    llarp_time_t lastShift = 0s;

    OutboundIntroSelector(const IntroSet& introSet, size_t initialIndex, llarp_time_t now);

    void
    PruneBadIntros(llarp_time_t now);

    void
    MarkIntroBad(const Introduction& marked, llarp_time_t now);

    bool
    IsIntroBad(const Introduction& intro, llarp_time_t now) const;

    std::optional<Introduction>
    SelectDiverseIntro(
        const RouterID& avoidRouter,
        llarp_time_t now,
        bool preferSameRouter,
        const Introduction& remoteIntro,
        const std::set<RouterID>& blacklist) const;

    bool
    ShiftIntroRouter(
        const RouterID& avoidRouter,
        llarp_time_t now,
        const Introduction& remoteIntro,
        const std::set<RouterID>& blacklist);

    ShiftResult
    ShiftIntroduction(
        llarp_time_t now,
        llarp_time_t shiftTimeout,
        const Introduction& remoteIntro,
        const std::set<RouterID>& blacklist);

    UpdateOutcome
    ApplyIntroSetUpdate(
        const IntroSet& foundIntro,
        llarp_time_t now,
        const Introduction& remoteIntro,
        const std::set<RouterID>& blacklist);

    std::optional<Introduction>
    FindIntroForRouter(const RouterID& router) const;

    std::optional<Introduction>
    FindAlternateIntroForRouter(
        const RouterID& router, const Introduction& exclude, llarp_time_t now) const;
  };

}  // namespace llarp::service
