#pragma once

#include <llarp/util/types.hpp>

#include <span>
#include <string>

namespace llarp
{
  struct BootstrapList;
  struct NetID;
  struct RouterContact;

  namespace service
  {
    struct ProtocolMessage;
    struct ProtocolPayload;
  }  // namespace service

  /// Friend-access wire-type helpers used by llarp-serialize without pulling in higher layers.
  struct WireTypeHelpers
  {
    static void
    Clear(BootstrapList& list);

    static void
    Fill(NetID& id, byte_t ch) noexcept;

    static void
    Clear(RouterContact& rc);

    static std::string
    Nick(const RouterContact& rc);

    static void
    PutBuffer(service::ProtocolMessage& msg, std::span<const byte_t> buf);

    static bool
    AssignPayload(service::ProtocolPayload& dst, std::span<const byte_t> buf);

    static std::span<const byte_t>
    PayloadSpan(const service::ProtocolPayload& src) noexcept;
  };
}  // namespace llarp
