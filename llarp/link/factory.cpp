#include <llarp/util/alloc.h>
#include "factory.hpp"
#include <llarp/dtls/dtls.hpp>
#include <llarp/iwp/iwp.hpp>

namespace llarp
{
  LinkFactory::LinkType
  LinkFactory::TypeFromName(std::string_view str)
  {
    if (str == "iwp")
      return LinkType::eLinkIWP;
    if (str == "dtls")
      return LinkType::eLinkDTLS;
    if (str == "mempipe")
      return LinkType::eLinkMempipe;
    return LinkType::eLinkUnknown;
  }

  std::string
  LinkFactory::NameFromType(LinkFactory::LinkType tp)
  {
    switch (tp)
    {
      case LinkType::eLinkIWP:
        return "iwp";
      case LinkType::eLinkDTLS:
        return "dtls";
      case LinkType::eLinkMempipe:
        return "mempipe";
      default:
        return "unspec";
    }
  }

  LinkFactory::Factory
  LinkFactory::Obtain(LinkFactory::LinkType tp, bool permitInbound)
  {
    switch (tp)
    {
      case LinkType::eLinkIWP:
        if (permitInbound)
          return [](std::shared_ptr<KeyManager> km,
                    std::shared_ptr<EventLoop> loop,
                    ILinkEventHandler& events,
                    runtime::Actor& worker) -> LinkLayer_ptr {
            return llarp::iwp::NewInboundLink(std::move(km), std::move(loop), events, worker);
          };
        return [](std::shared_ptr<KeyManager> km,
                  std::shared_ptr<EventLoop> loop,
                  ILinkEventHandler& events,
                  runtime::Actor& worker) -> LinkLayer_ptr {
          return llarp::iwp::NewOutboundLink(std::move(km), std::move(loop), events, worker);
        };
      default:
        return nullptr;
    }
  }
}  // namespace llarp
