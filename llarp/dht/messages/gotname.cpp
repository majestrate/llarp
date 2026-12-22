#include <llarp/dht/messages/gotname.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/path/path_context.hpp>
#include <algorithm>

namespace llarp::dht
{
  constexpr size_t NameSizeLimit = 128;

  GotNameMessage::GotNameMessage(const Key_t& from, uint64_t txid, service::EncryptedName data)
      : IMessage(from), result(std::move(data)), TxID(txid)
  {
    if (result.ciphertext.size() > NameSizeLimit)
      throw std::invalid_argument("name data too big");
  }

  runtime::Task<bool>
  GotNameMessage::HandleMessage(struct llarp_dht_context* ctx, std::vector<Ptr_t>&) const
  {
    auto pathset = ctx->impl->GetRouter()->pathContext().GetLocalPathSet(pathID);
    if (pathset == nullptr)
      co_return false;
    auto copy = std::make_shared<const GotNameMessage>(*this);
    co_return pathset->HandleGotNameMessage(copy);
  }

}  // namespace llarp::dht
