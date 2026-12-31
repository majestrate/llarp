#pragma once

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
#include <span>
#include <string>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct RouterContact;
}  // namespace llarp

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  struct ProtocolFrame;

  /// Owns the path::Builder / path::PathSet lifecycle for an OutboundContext.
  struct OutboundPathBuilder final : public path::Builder
  {
    struct Hooks
    {
      std::function<std::string()> name;
      std::function<bool()> shouldBundleRC;
      std::function<bool(llarp_time_t)> shouldBuildMore;
      std::function<runtime::Task<std::optional<std::vector<RouterContact>>>()> getHopsForBuild;
      std::function<void(path::Path_ptr)> onPathBuilt;
      std::function<void(path::Path_ptr)> onPathBuildTimeout;
      std::function<void(path::Path_ptr, RouterID)> onPathBuildFailedAt;
      std::function<void(path::Path_ptr)> onPathDied;
      std::function<bool(path::Path_ptr, const PathID_t&, uint64_t)> onPathDataDrop;
      std::function<runtime::Task<bool>(path::Path_ptr, ProtocolFrame&&)> onHSFrame;
      std::function<bool(path::Path_ptr, ProtocolFrame&&)> onHSFrameFast;
      std::function<void(std::span<const byte_t>, ProtocolType)> onSendPacketToRemote;
      std::function<path::PathSet_ptr()> getSelf;
      std::function<std::weak_ptr<path::PathSet>()> getWeak;
    };

    OutboundPathBuilder(
        AbstractRouter* router,
        size_t numDesiredPaths,
        size_t numHops,
        runtime::Actor& actor,
        Hooks hooks);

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

    void
    BlacklistSNode(const RouterID snode) override;

    runtime::Task<std::optional<std::vector<RouterContact>>>
    GetHopsForBuild() override;

    void
    HandlePathBuilt(path::Path_ptr path) override;

    void
    HandlePathBuildTimeout(path::Path_ptr path) override;

    void
    HandlePathBuildFailedAt(path::Path_ptr path, RouterID hop) override;

    void
    HandlePathDied(path::Path_ptr path) override;

    bool
    HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq) override;

    runtime::Task<bool>
    HandlePathHiddenServiceFrame(path::Path_ptr p, ProtocolFrame&& frame) override;

    bool
    HandlePathHiddenServiceFrameFast(path::Path_ptr p, ProtocolFrame&& frame) override;

    void
    SendPacketToRemote(std::span<const byte_t> pkt, ProtocolType t) override;

   private:
    Hooks m_Hooks;
  };

}  // namespace llarp::service
