#include <llarp/routing/message.hpp>
#include <llarp/routing/message_view.hpp>
#include <llarp/serialize.hpp>

namespace llarp::routing
{
  MessageView::MessageView(const PathTransferMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const TransferTrafficMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const service::ProtocolFrame& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const PathLatencyMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const DHTMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const DataDiscardMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const PathConfirmMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const ObtainExitMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const GrantExitMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const RejectExitMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const UpdateExitMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const UpdateExitVerifyMessage& msg) noexcept : value{&msg}
  {}
  MessageView::MessageView(const CloseExitMessage& msg) noexcept : value{&msg}
  {}

  MessageView::MessageView(const Message& msg)
      : value{std::visit(
            [](const auto& m) -> Variant_t { return &m; }, static_cast<const MessageVariant&>(msg))}
  {}

  const MessageHeader&
  MessageView::Header() const
  {
    return std::visit([](const auto* m) -> const MessageHeader& { return *m; }, value);
  }

  size_t
  MessageView::total_size() const noexcept
  {
    std::array<byte_t, constants::routing_message_max_size> buffer;
    auto storage = std::span<byte_t>{buffer};
    auto buf = storage;
    try
    {
      serialize::Encode(buf, *this);
      return llarp::span_consumed(storage, buf).size();
    }
    catch (const std::exception&)
    {
      return 0;
    }
  }
}  // namespace llarp::routing
