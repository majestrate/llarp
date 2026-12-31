#include <llarp/messages/link_message.hpp>
#include <llarp/messages/link_message_view.hpp>

namespace llarp
{
  LinkMessageView::LinkMessageView(const RelayUpstreamMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const RelayDownstreamMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const LR_CommitMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const LR_StatusMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const DHTImmediateMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const LinkIntroMessage& m) noexcept : ptr(&m)
  {}
  LinkMessageView::LinkMessageView(const DiscardMessage& m) noexcept : ptr(&m)
  {}

  LinkMessageView::LinkMessageView(const LinkMessage& m)
      : ptr(std::visit(
            [](const auto& inner) -> Variant { return &inner; },
            static_cast<const LinkMessageVariant&>(m)))
  {}

  const LinkMessageHeader&
  LinkMessageView::Header() const
  {
    return std::visit([](const auto* m) -> const LinkMessageHeader& { return *m; }, ptr);
  }

  const char*
  LinkMessageView::Name() const
  {
    return std::visit([](const auto* m) -> const char* { return m->Name(); }, ptr);
  }

  uint16_t
  LinkMessageView::Priority() const
  {
    return std::visit([](const auto* m) -> uint16_t { return m->Priority(); }, ptr);
  }
}  // namespace llarp
