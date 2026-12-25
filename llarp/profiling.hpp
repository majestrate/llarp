#pragma once

#include <llarp/path/path.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/fs.hpp>

#include <atomic>
#include <map>
#include <optional>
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

  struct Profiling
  {
    explicit Profiling(runtime::Actor& actor);

    static constexpr int profiling_chances = 4;

    /// generic variant
    runtime::Task<bool>
    IsBad(const RouterID& r, uint64_t chances = profiling_chances);

    /// check if this router should have paths built over it
    runtime::Task<bool>
    IsBadForPath(const RouterID& r, uint64_t chances = profiling_chances);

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
    MarkPathTimeout(path::Path* p);

    runtime::Task<void>
    MarkPathFail(path::Path* p);

    runtime::Task<void>
    MarkPathSuccess(path::Path* p);

    runtime::Task<void>
    MarkHopFail(const RouterID& r);

    runtime::Task<void>
    ClearProfile(const RouterID& r);

    runtime::Task<void>
    Tick();

    runtime::Task<void>
    Tick(llarp_time_t now);

    /// number of stored router profiles
    runtime::Task<size_t>
    NumProfiles();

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

    runtime::Actor& m_Actor;
    std::map<RouterID, RouterProfile> m_Profiles;
    llarp_time_t m_LastSave = 0s;
    std::atomic<bool> m_DisableProfiling;
  };

}  // namespace llarp
