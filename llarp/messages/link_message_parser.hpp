#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>

#include <span>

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

   private:
    AbstractRouter* router;
  };
}  // namespace llarp
