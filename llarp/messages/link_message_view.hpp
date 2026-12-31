#pragma once

#include <llarp/messages/link_message_header.hpp>

#include <cstdint>
#include <variant>

namespace llarp
{
  struct RelayUpstreamMessage;
  struct RelayDownstreamMessage;
  struct LR_CommitMessage;
  struct LR_StatusMessage;
  struct DHTImmediateMessage;
  struct LinkIntroMessage;
  struct DiscardMessage;
  struct LinkMessage;

  struct LinkMessageView
  {
    using Variant = std::variant<
        const RelayUpstreamMessage*,
        const RelayDownstreamMessage*,
        const LR_CommitMessage*,
        const LR_StatusMessage*,
        const DHTImmediateMessage*,
        const LinkIntroMessage*,
        const DiscardMessage*>;

    Variant ptr;

    LinkMessageView(const RelayUpstreamMessage& m) noexcept;
    LinkMessageView(const RelayDownstreamMessage& m) noexcept;
    LinkMessageView(const LR_CommitMessage& m) noexcept;
    LinkMessageView(const LR_StatusMessage& m) noexcept;
    LinkMessageView(const DHTImmediateMessage& m) noexcept;
    LinkMessageView(const LinkIntroMessage& m) noexcept;
    LinkMessageView(const DiscardMessage& m) noexcept;
    LinkMessageView(const LinkMessage& m);

    const LinkMessageHeader&
    Header() const;

    const char*
    Name() const;

    uint16_t
    Priority() const;

    template <typename T>
    const T*
    as() const noexcept
    {
      const auto* p = std::get_if<const T*>(&ptr);
      return p ? *p : nullptr;
    }
  };
}  // namespace llarp
