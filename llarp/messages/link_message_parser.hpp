#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>

#include <span>
#include <vector>

namespace llarp
{
  struct AbstractRouter;
  struct ILinkSession;

  struct LinkMessageParser
  {
    explicit LinkMessageParser(AbstractRouter* router);
    ~LinkMessageParser();

    /// parse and handle a link message from a link session
    runtime::Task<bool>
    ProcessFrom(ILinkSession* from, std::span<const byte_t> buf);

    /// parse and handle an owned link message buffer, enabling zero-copy in-place
    /// transit forwarding on intermediate relay hops
    runtime::Task<bool>
    ProcessFrom(ILinkSession* from, std::vector<byte_t> buf);

   private:
    AbstractRouter* router;
  };
}  // namespace llarp
