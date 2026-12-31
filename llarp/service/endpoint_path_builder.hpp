#pragma once

#include <llarp/constants/path.hpp>
#include <llarp/path/path.hpp>
#include <llarp/path/pathbuilder.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/protocol_type.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct NetworkConfig;
  struct RouterContact;
}  // namespace llarp

namespace llarp::dht
{
  struct GotIntroMessage;
  struct GotRouterMessage;
  struct GotNameMessage;
}  // namespace llarp::dht

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct EncryptedIntroSet;
  struct ProtocolFrame;

  /// Owns the path::Builder / path::PathSet lifecycle, intro-path selection policy,
  /// and rebuild rules for an Endpoint.
  struct EndpointPathBuilder final : public path::Builder
  {
    struct Hooks
    {
      std::function<std::string()> name;
      std::function<bool()> shouldBundleRC;
      std::function<std::set<RouterID>()> snodeBlacklist;
      std::function<void()> onIntroPathDied;
      std::function<bool(llarp_time_t)> shouldPublishDescriptors;
      std::function<bool(const EncryptedIntroSet&, AbstractRouter*)> publishIntroSet;
      std::function<void(const RouterID&)> blacklistSNode;
      std::function<bool(std::shared_ptr<const dht::GotIntroMessage>)> onGotIntro;
      std::function<bool(std::shared_ptr<const dht::GotRouterMessage>)> onGotRouter;
      std::function<bool(std::shared_ptr<const dht::GotNameMessage>)> onGotName;
      std::function<runtime::Task<bool>(path::Path_ptr, ProtocolFrame&&)> onHSFrame;
      std::function<bool(path::Path_ptr, ProtocolFrame&&)> onHSFrameFast;
      std::function<void(std::span<const byte_t>, ProtocolType)> onSendPacketToRemote;
      std::function<path::PathSet_ptr()> getSelf;
      std::function<std::weak_ptr<path::PathSet>()> getWeak;
    };

    EndpointPathBuilder(
        AbstractRouter* router,
        runtime::Actor& actor,
        size_t numDesiredPaths,
        size_t numHops,
        Hooks hooks);

    void
    Configure(const NetworkConfig& conf);

    path::Path::UniqueEndpointSet_t
    GetUniqueEndpointsForLookup() const;

    runtime::Task<void>
    RebuildIntroPaths(size_t count);

    path::PathSet_ptr
    GetSelf() override;

    std::weak_ptr<path::PathSet>
    GetWeak() override;

    std::string
    Name() const override;

    bool
    ShouldBundleRC() const override;

    bool
    ShouldBuildMore(llarp_time_t now) const override;

    path::PathRole
    GetRoles() const override;

    bool
    ShouldPublishDescriptors(llarp_time_t now) const override;

    bool
    PublishIntroSet(const EncryptedIntroSet& introset, AbstractRouter* r) override;

    void
    BlacklistSNode(const RouterID snode) override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    void
    PathBuildStarted(path::Path_ptr path) override;

    void
    HandlePathBuilt(path::Path_ptr path) override;

    void
    HandlePathDied(path::Path_ptr path) override;

    bool
    HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq) override;

    bool
    HandleGotIntroMessage(std::shared_ptr<const dht::GotIntroMessage> msg) override;

    bool
    HandleGotRouterMessage(std::shared_ptr<const dht::GotRouterMessage> msg) override;

    bool
    HandleGotNameMessage(std::shared_ptr<const dht::GotNameMessage> msg) override;

    runtime::Task<bool>
    HandlePathHiddenServiceFrame(path::Path_ptr p, ProtocolFrame&& frame) override;

    bool
    HandlePathHiddenServiceFrameFast(path::Path_ptr p, ProtocolFrame&& frame) override;

    void
    SendPacketToRemote(std::span<const byte_t> pkt, ProtocolType t) override;

   private:
    runtime::Actor& m_Actor;
    Hooks m_Hooks;
  };

}  // namespace llarp::service
