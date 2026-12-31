#pragma once

#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>

#include <memory>
#include <span>

namespace llarp::test
{
  struct LinkMessageParserTestPeer;
}  // namespace llarp::test

namespace llarp
{
  struct AbstractRouter;
  struct ILinkMessage;
  struct ILinkSession;

  struct LinkMessageParser
  {
    friend struct test::LinkMessageParserTestPeer;

    LinkMessageParser(AbstractRouter* router);
    ~LinkMessageParser();

    /// start processig message from a link session
    runtime::Task<bool>
    ProcessFrom(ILinkSession* from, std::span<const byte_t> buf);

   private:
    bool
    ParseFrom(ILinkSession* from, std::span<const byte_t> buf, std::unique_ptr<ILinkMessage>&);
    AbstractRouter* router;

    struct msg_holder_t;

    std::unique_ptr<msg_holder_t> holder;
  };
}  // namespace llarp
