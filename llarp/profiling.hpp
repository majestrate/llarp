#pragma once

#include <llarp/path/path.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/fs.hpp>

#include <atomic>
#include <compare>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace llarp::serialize
{
  class BEncode;
}  // namespace llarp::serialize

namespace llarp
{

  struct RouterProfile
  {
    static constexpr size_t MaxSize = 256;
    uint64_t connectTimeoutCount = 0;
    uint64_t connectGoodCount = 0;
    uint64_t pathSuccessCount = 0;
    uint64_t pathFailCount = 0;
    uint64_t pathTimeoutCount = 0;
    llarp_time_t lastUpdated = 0s;
    llarp_time_t lastDecay = 0s;
    uint64_t version = llarp::constants::proto_version;

    RouterProfile() = default;

    friend class llarp::serialize::BEncode;

    bool
    IsGood(uint64_t chances) const;

    bool
    IsGoodForConnect(uint64_t chances) const;

    bool
    IsGoodForPath(uint64_t chances) const;

    /// return true if every tracked counter has decayed to zero
    bool
    Empty() const;

    /// decay stats
    void
    Decay(llarp_time_t now);

    // rotate stats if timeout reached
    void
    Tick(llarp_time_t now);
  };

  struct PairKey
  {
    RouterID from;
    RouterID to;

    PairKey() = default;
    PairKey(RouterID from_, RouterID to_);

    std::strong_ordering
    operator<=>(const PairKey& other) const = default;
  };

  struct RemotePairKey
  {
    RouterID answerer;
    RouterID from;
    RouterID to;

    RemotePairKey() = default;
    RemotePairKey(RouterID answerer_, RouterID from_, RouterID to_);

    bool
    operator<(const RemotePairKey& other) const;
  };

  struct PairProfile
  {
    // Worst-case bencoded entry in serialize::BEncode::encode(Profiling):
    // d(1) + 2*38B RouterIDs + 5*25B 64-bit ints + e(1) = 203 bytes.
    static constexpr size_t MaxSize = 256;
    uint64_t successCount = 0;
    uint64_t failCount = 0;
    uint64_t timeoutCount = 0;
    llarp_time_t lastUpdated = 0s;
    llarp_time_t lastDecay = 0s;

    bool
    Empty() const;

    void
    Decay(llarp_time_t now);

    void
    Tick(llarp_time_t now);

    bool
    IsGood(uint64_t chances) const;

    uint64_t
    Samples() const;
  };

  struct HopStatsRecord
  {
    RouterID from;
    RouterID to;
    uint64_t successCount = 0;
    uint64_t failCount = 0;
    uint64_t timeoutCount = 0;
    llarp_time_t lastUpdated = 0s;

    HopStatsRecord() = default;
    HopStatsRecord(
        RouterID from_,
        RouterID to_,
        uint64_t success,
        uint64_t fails,
        uint64_t timeouts,
        llarp_time_t updated);
  };

  struct Profiling
  {
    explicit Profiling(runtime::Actor& actor);

    static constexpr int profiling_chances = 4;
    static constexpr size_t HopStatsReplyCap = 8;
    static constexpr auto RemoteStatsTTL = 1min;
    static constexpr size_t DistinctFailOverThreshold = 4;
    static constexpr size_t SmallSuccessSet = 4;
    static constexpr auto SaveInterval = 1min;
    static constexpr auto SaveRetryBackoff = 30s;

    /// generic variant
    runtime::Task<bool>
    IsBad(const RouterID& r, uint64_t chances = profiling_chances);

    /// check if this router should have paths built over it
    runtime::Task<bool>
    IsBadForPath(const RouterID& r, uint64_t chances = profiling_chances);

    /// check if next is usable after prev
    runtime::Task<bool>
    IsBadForPathAfter(
        const RouterID& prev, const RouterID& next, uint64_t chances = profiling_chances);

    /// true if this router only succeeds with a small peer set
    runtime::Task<bool>
    IsPeerExhausting(const RouterID& r);

    /// check if this router should be connected directly to
    runtime::Task<bool>
    IsBadForConnect(const RouterID& r, uint64_t chances = profiling_chances);

    /// return true if profiling currently considers this router unusable
    runtime::Task<bool>
    ShouldPurge(const RouterID& r);

    runtime::Task<void>
    MarkConnectTimeout(const RouterID& r);

    runtime::Task<void>
    MarkConnectSuccess(const RouterID& r);

    runtime::Task<void>
    MarkPathTimeout(path::Path& p);

    runtime::Task<void>
    MarkPathFail(path::Path& p);

    runtime::Task<void>
    MarkPathSuccess(path::Path& p);

    /// credit hops that are still forwarding so later failures cannot outpace success
    runtime::Task<void>
    MarkPathHealthy(path::Path& p);

    runtime::Task<void>
    MarkPairSuccess(const RouterID& from, const RouterID& to);

    runtime::Task<void>
    MarkPairFail(const RouterID& from, const RouterID& to);

    runtime::Task<void>
    MarkPairTimeout(const RouterID& from, const RouterID& to);

    runtime::Task<void>
    MarkHopFail(const RouterID& r);

    runtime::Task<void>
    ClearProfile(const RouterID& r);

    /// Return this router's pair stats, optionally filtered to one peer.
    runtime::Task<std::vector<HopStatsRecord>>
    GetHopStats(std::optional<RouterID> peer = std::nullopt);

    runtime::Task<bool>
    ApplyRemoteHopStats(const RouterID& from, std::vector<HopStatsRecord> records);

    /// true if local history is thin, T is near globally bad, or R looks exhausted
    runtime::Task<bool>
    ShouldQueryHopStats(const RouterID& target, std::optional<RouterID> peer = std::nullopt);

    runtime::Task<void>
    Tick();

    runtime::Task<void>
    Tick(llarp_time_t now);

    /// number of stored router profiles
    runtime::Task<size_t>
    NumProfiles();

    runtime::Task<size_t>
    NumPairs();

    runtime::Task<bool>
    Load(const fs::path fname);

    runtime::Task<bool>
    Save(const fs::path fname, runtime::Actor& diskActor);

    /// Load profiles from disk. Safe before the actor starts.
    bool
    LoadNow(const fs::path fname);

    /// Save profiles to disk. Must be called on the profiling actor, or before it starts.
    bool
    SaveNow(const fs::path fname);

    /// Encode profiles on the profiling actor. Empty means profiling is disabled.
    runtime::Task<std::optional<std::vector<byte_t>>>
    EncodeForSave();

    /// Record a successful profile write. Must run on the profiling actor.
    runtime::Task<void>
    MarkSaved();

    bool
    ShouldSave(llarp_time_t now) const;

    /// Mark a save as started so overlapping writes are not spawned.
    bool
    BeginSave(llarp_time_t now);

    void
    Disable();

    void
    Enable();

    runtime::Actor&
    Actor() noexcept;

    const runtime::Actor&
    Actor() const noexcept;

   private:
    friend class llarp::serialize::BEncode;

    std::optional<std::vector<byte_t>>
    EncodeNow() const;

    RouterProfile&
    ProfileFor(const RouterID& r);

    PairProfile&
    PairFor(const RouterID& from, const RouterID& to);

    bool
    PairIsBad(const PairKey& key, uint64_t chances) const;

    bool
    EveryoneFailsOver(const RouterID& r) const;

    bool
    IsPeerExhausting(const RouterID& r) const;

    std::set<RouterID>
    SuccessPeers(const RouterID& r) const;

    std::set<RouterID>
    FailedPeers(const RouterID& r) const;

    std::set<RouterID>
    FailedOverBy(const RouterID& r) const;

    const PairProfile*
    FindPair(const RouterID& from, const RouterID& to) const;

    const PairProfile*
    FindRemotePair(const RouterID& from, const RouterID& to) const;

    const PairProfile*
    FindRemotePairFrom(const RouterID& answerer, const RouterID& from, const RouterID& to) const;

    std::set<RouterID>
    RemoteFailedOverBy(const RouterID& r) const;

    std::set<RouterID>
    RemoteSuccessPeers(const RouterID& answerer, const RouterID& r) const;

    std::set<RouterID>
    RemoteFailedPeers(const RouterID& answerer, const RouterID& r) const;

    bool
    HasFreshRemoteStats(const RouterID& target) const;

    bool
    LocalHistoryThin(const RouterID& target, std::optional<RouterID> peer, uint64_t chances) const;

    void
    DecayPairs(llarp_time_t now);

    void
    ExpireRemoteStats(llarp_time_t now);

    runtime::Actor& m_Actor;
    std::map<RouterID, RouterProfile> m_Profiles;
    std::map<PairKey, PairProfile> m_Pairs;
    std::map<RemotePairKey, PairProfile> m_RemotePairs;
    llarp_time_t m_LastSave = 0s;
    std::atomic<llarp_time_t::rep> m_LastSaveAttempt{0};
    std::atomic<bool> m_DisableProfiling;
    std::atomic<bool> m_SaveInFlight{false};
  };

}  // namespace llarp
