#pragma once

#include <llarp/constants/path.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/util/decaying_hashset.hpp>

#include <atomic>
#include <set>

namespace llarp::runtime
{
  class Actor;
}

namespace llarp::path
{
  // milliseconds waiting between builds on a path per router
  static constexpr auto MIN_PATH_BUILD_INTERVAL = 500ms;
  static constexpr auto PATH_BUILD_RATE = 100ms;

  /// limiter for path builds
  /// prevents overload and such
  class BuildLimiter
  {
    util::DecayingHashSet<RouterID> m_EdgeLimiter;

   public:
    /// attempt a build
    /// return true if we are allowed to continue
    bool
    Attempt(const RouterID& router);

    /// decay limit entries
    void
    Decay(llarp_time_t now);

    /// return true if this router is currently limited
    bool
    Limited(const RouterID& router) const;
  };

  struct Builder : public PathSet
  {
   private:
    llarp_time_t m_LastWarn = 0s;

   protected:
    virtual bool
    UrgentBuild(llarp_time_t now) const;

    /// return true if we hit our soft limit for building paths too fast on a first hop
    bool
    BuildCooldownHit(RouterID edge) const;

    /// pick a first hop
    /// coolingDown is set when eligible edges exist but each is build-limited
    runtime::Task<std::optional<RouterContact>>
    SelectFirstHop(std::set<RouterID> exclude, bool& coolingDown) const;

   private:
    runtime::Actor& m_BuilderActor;

    void
    DoPathBuildBackoff();

    runtime::Task<void>
    RefreshTimedOutRouter(RouterID router);

   protected:
    AbstractRouter& m_router;

   public:
    SecretKey enckey;
    size_t numHops;
    llarp_time_t lastBuild = 0s;
    llarp_time_t buildIntervalLimit = MIN_PATH_BUILD_INTERVAL;

   protected:
    /// flag for PathSet::Stop()
    std::atomic<bool> _run;

   public:
    /// construct
    Builder(
        AbstractRouter* p_router, size_t numDesiredPaths, size_t numHops, runtime::Actor& actor);

    virtual ~Builder() = default;

    bool
    ShouldBuildMore(llarp_time_t now) const override;

    /// should we bundle RCs in builds?
    virtual bool
    ShouldBundleRC() const = 0;

    void
    ResetInternalState() override;

    /// return true if we hit our soft limit for building paths too fast
    bool
    BuildCooldownHit(llarp_time_t now) const;

    /// get roles for this path builder
    virtual PathRole
    GetRoles() const;

    BuildStats
    CurrentBuildStats() const;

    bool
    Stop() override;

    bool
    IsStopped() const override;

    bool
    ShouldRemove() const override;

    llarp_time_t
    Now() const override;

    /// actor that owns this path builder's state
    runtime::Actor&
    BuilderActor() const noexcept;

    runtime::Task<void>
    Tick(llarp_time_t now) override;

    runtime::Task<void>
    BuildOne(PathRole roles = ePathRoleAny) override;

    runtime::Task<void>
    BuildOneAlignedTo(RouterID endpoint) override;

    /// Build a path ending at endpoint and wait until it is ready or the build times out.
    runtime::Task<Path_ptr>
    BuildAndWaitAlignedTo(
        RouterID endpoint, PathRole roles = ePathRoleDHT, llarp_time_t lifetime = short_lifetime);

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsAlignedToForBuild(RouterID endpoint, std::set<RouterID> exclude = {});

    void
    Build(std::vector<RouterContact> hops, PathRole roles = ePathRoleAny) override;

    /// Start a path build and return the path, or nullptr if the build cannot start.
    Path_ptr
    StartBuild(
        std::vector<RouterContact> hops,
        PathRole roles = ePathRoleAny,
        llarp_time_t lifetime = default_lifetime);

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    runtime::Task<void>
    ManualRebuild(size_t N, PathRole roles = ePathRoleAny);

    virtual const SecretKey&
    GetTunnelEncryptionSecretKey() const;

    void
    HandlePathBuilt(Path_ptr p) override;

    void
    HandlePathBuildTimeout(Path_ptr p) override;

    void
    HandlePathBuildFailedAt(Path_ptr p, RouterID hop) override;
  };

  using Builder_ptr = std::shared_ptr<Builder>;

}  // namespace llarp::path
