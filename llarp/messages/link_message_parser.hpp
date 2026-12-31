#pragma once

#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <optional>
#include <span>

namespace llarp::test
{
  struct LinkMessageParserTestPeer;
}  // namespace llarp::test

namespace llarp
{
  struct AbstractRouter;
  struct LinkMessage;
  struct ILinkSession;

  struct LinkMessageParser
  {
    friend struct test::LinkMessageParserTestPeer;

    explicit LinkMessageParser(AbstractRouter* router);

    /// start processing message from a link session
    runtime::Task<bool>
    ProcessFrom(ILinkSession* from, std::span<const byte_t> buf);

   private:
    bool
    ParseFrom(ILinkSession* from, std::span<const byte_t> buf, std::optional<LinkMessage>& out);
    AbstractRouter* router;
  };
}  // namespace llarp
