#pragma once

#include "llarp/util/thread/threading.hpp"

#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>

#include <memory>
#include <span>

namespace llarp
{
  struct AbstractRouter;
  struct ILinkMessage;
  struct ILinkSession;

  struct LinkMessageParser
  {
    LinkMessageParser(AbstractRouter* router);
    ~LinkMessageParser();

    /// start processig message from a link session
    runtime::Task<bool>
    ProcessFrom(ILinkSession* from, std::span<const byte_t> buf);

    /// called when the message is fully read
    /// return true when the message was accepted otherwise returns false
    runtime::Task<bool>
    MessageDone();

    /// resets internal state
    void
    Reset();

   private:
    bool
    ParseFrom(ILinkSession* from, std::span<const byte_t> buf, std::unique_ptr<ILinkMessage>&);
    AbstractRouter* router;
    ILinkSession* from;
    ILinkMessage* msg;
    util::Mutex m_ParserAccess;

    struct msg_holder_t;

    std::unique_ptr<msg_holder_t> holder;
  };
}  // namespace llarp