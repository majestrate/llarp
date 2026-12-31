#include <llarp/util/alloc.h>
#include <llarp/service/outbound_path_builder.hpp>

#include <utility>

namespace llarp::service
{
  OutboundPathBuilder::OutboundPathBuilder(
      AbstractRouter* router,
      size_t numDesiredPaths,
      size_t numHops,
      runtime::Actor& actor,
      Hooks hooks)
      : path::Builder{router, numDesiredPaths, numHops, actor}, m_Hooks(std::move(hooks))
  {}

  path::PathSet_ptr
  OutboundPathBuilder::GetSelf()
  {
    return m_Hooks.getSelf();
  }

  std::weak_ptr<path::PathSet>
  OutboundPathBuilder::GetWeak()
  {
    return m_Hooks.getWeak();
  }

  std::string
  OutboundPathBuilder::Name() const
  {
    return m_Hooks.name();
  }

  bool
  OutboundPathBuilder::ShouldBundleRC() const
  {
    return m_Hooks.shouldBundleRC();
  }

  bool
  OutboundPathBuilder::ShouldBuildMore(llarp_time_t now) const
  {
    return m_Hooks.shouldBuildMore(now);
  }

  void
  OutboundPathBuilder::BlacklistSNode(const RouterID)
  {}

  runtime::Task<std::optional<std::vector<RouterContact>>>
  OutboundPathBuilder::GetHopsForBuild()
  {
    return m_Hooks.getHopsForBuild();
  }

  void
  OutboundPathBuilder::HandlePathBuilt(path::Path_ptr path)
  {
    path::Builder::HandlePathBuilt(path);
    m_Hooks.onPathBuilt(std::move(path));
  }

  void
  OutboundPathBuilder::HandlePathBuildTimeout(path::Path_ptr path)
  {
    m_Hooks.onPathBuildTimeout(path);
    path::Builder::HandlePathBuildTimeout(std::move(path));
  }

  void
  OutboundPathBuilder::HandlePathBuildFailedAt(path::Path_ptr path, RouterID hop)
  {
    m_Hooks.onPathBuildFailedAt(path, hop);
    path::Builder::HandlePathBuildFailedAt(std::move(path), hop);
  }

  void
  OutboundPathBuilder::HandlePathDied(path::Path_ptr path)
  {
    m_Hooks.onPathDied(std::move(path));
  }

  bool
  OutboundPathBuilder::HandlePathDataDrop(path::Path_ptr p, const PathID_t& dst, uint64_t seq)
  {
    return m_Hooks.onPathDataDrop(std::move(p), dst, seq);
  }

  runtime::Task<bool>
  OutboundPathBuilder::HandlePathHiddenServiceFrame(path::Path_ptr p, ProtocolFrame&& frame)
  {
    return m_Hooks.onHSFrame(std::move(p), std::move(frame));
  }

  bool
  OutboundPathBuilder::HandlePathHiddenServiceFrameFast(path::Path_ptr p, ProtocolFrame&& frame)
  {
    return m_Hooks.onHSFrameFast(std::move(p), std::move(frame));
  }

  void
  OutboundPathBuilder::SendPacketToRemote(std::span<const byte_t> pkt, ProtocolType t)
  {
    m_Hooks.onSendPacketToRemote(pkt, t);
  }

}  // namespace llarp::service
