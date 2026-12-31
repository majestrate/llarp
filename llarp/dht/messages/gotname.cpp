#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>

#include <algorithm>

namespace llarp::dht
{
  constexpr size_t NameSizeLimit = 128;

  GotNameMessage::GotNameMessage(const Key_t& from, uint64_t txid, service::EncryptedName data)
      : MessageHeader(from), result(std::move(data)), TxID(txid)
  {
    if (result.ciphertext.size() > NameSizeLimit)
      throw std::invalid_argument("name data too big");
  }

  runtime::Task<bool>
  HandleMessage(
      const GotNameMessage& msg,
      llarp_dht_context* ctx,
      [[maybe_unused]] std::vector<Message>& replies)
  {
    auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(msg.pathID);
    if (pathset == nullptr)
      co_return false;
    auto copy = std::make_shared<const GotNameMessage>(msg);
    co_return pathset->HandleGotNameMessage(copy);
  }
}  // namespace llarp::dht
