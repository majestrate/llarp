#pragma once

#include <llarp/link/session.hpp>
#include <llarp/path/path_types.hpp>

#include <vector>

namespace llarp
{
  struct ILinkSession;
  struct AbstractRouter;

  /// parsed link layer message
  struct ILinkMessage
  {
    /// who did this message come from or is going to
    ILinkSession* session = nullptr;
    uint64_t version = llarp::constants::proto_version;

    PathID_t pathid;
    /// Optional local-only flow sub-key (never serialized on the wire) used by endpoints to
    /// isolate multiple conversations that share the same PathID_t inside OutboundMessageHandler.
    uint64_t flow_key = 0;

    ILinkMessage() = default;
    ILinkMessage(const ILinkMessage&);
    ILinkMessage(ILinkMessage&&) noexcept;
    ILinkMessage&
    operator=(const ILinkMessage&);
    ILinkMessage&
    operator=(ILinkMessage&&) noexcept;

    virtual ~ILinkMessage() = default;

    virtual runtime::Task<bool>
    HandleMessage(AbstractRouter* router) = 0;

    virtual void
    Clear() = 0;

    // the name of this kind of message
    virtual const char*
    Name() const = 0;

    /// get message prority, higher value means more important
    virtual uint16_t
    Priority() const;
  };

}  // namespace llarp
