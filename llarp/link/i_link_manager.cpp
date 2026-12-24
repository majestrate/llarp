#include <llarp/link/i_link_manager.hpp>

namespace llarp
{
  runtime::Task<void>
  ILinkManager::SendBatchNoWait(RouterID remote, std::vector<ILinkLayer::OutboundMessageItem> batch)
  {
    for (auto& item : batch)
      co_await SendTo(remote, std::move(item.message), item.priority);
  }

  runtime::Task<ILinkManager::SessionLookupResult>
  ILinkManager::LookupSession(RouterID remote) const
  {
    SessionLookupResult res{};
    res.is_client = co_await SessionIsClient(remote);
    if (co_await HasSessionTo(remote))
    {
      ForEachOutboundLink([&](LinkLayer_ptr link) {
        if (not res.link)
          res.link = std::move(link);
      });
    }
    co_return res;
  }

  void
  ILinkManager::TriggerPumpLinks()
  {}
}  // namespace llarp
