#include <llarp/messages/link_message.hpp>

namespace llarp
{
  runtime::Task<bool>
  HandleLinkMessage(LinkMessage& msg, AbstractRouter* router)
  {
    return std::visit(
        [router](auto& m) -> runtime::Task<bool> { return m.HandleMessage(router); },
        static_cast<LinkMessageVariant&>(msg));
  }
}  // namespace llarp
