#include <llarp/util/alloc.h>
#include <llarp/link/session.hpp>

namespace llarp
{
  bool
  ILinkSession::IsRelay() const
  {
    return GetRemoteRC().IsPublicRouter();
  }

}  // namespace llarp
