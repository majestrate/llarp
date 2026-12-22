#include <llarp/util/alloc.h>
#include <llarp/messages/relay.hpp>

#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>

namespace llarp
{
  void
  RelayUpstreamMessage::Clear()
  {
    Zero(pathid);
    X.Clear();
    Zero(Y);
    version = 0;
  }

  runtime::Task<bool>
  RelayUpstreamMessage::HandleMessage(AbstractRouter* r) const
  {
    auto path = r->pathContext().GetByDownstream(session->GetPubKey(), pathid);
    if (path)
    {
      std::vector<byte_t> payload(X.data(), X.data() + X.size());
      co_await path->HandleUpstream(std::move(payload), Y, r);
    }
    co_return true;
  }

  void
  RelayDownstreamMessage::Clear()
  {
    pathid.Zero();
    X.Clear();
    Zero(Y);
    version = 0;
  }

  runtime::Task<bool>
  RelayDownstreamMessage::HandleMessage(AbstractRouter* r) const
  {
    auto path = r->pathContext().GetByUpstream(session->GetPubKey(), pathid);
    if (path)
    {
      std::vector<byte_t> payload(X.data(), X.data() + X.size());
      co_await path->HandleDownstream(std::move(payload), Y, r);
    }
    co_return true;
  }
}  // namespace llarp
