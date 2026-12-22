#include <llarp/util/alloc.h>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/routing/dht_message.hpp>

namespace llarp::dht
{
  FindNameMessage::FindNameMessage(const Key_t& from, Key_t namehash, uint64_t txid)
      : IMessage(from), NameHash(std::move(namehash)), TxID(txid)
  {}

  runtime::Task<bool>
  FindNameMessage::HandleMessage(struct llarp_dht_context* dht, std::vector<Ptr_t>& replies) const
  {
    auto r = dht->impl->GetRouter();
    if (pathID.IsZero() or not r->IsServiceNode())
      co_return false;

    // opennet case.
    replies.emplace_back(new GotNameMessage(dht::Key_t{}, TxID, service::EncryptedName{}));
    co_return true;
  }

}  // namespace llarp::dht
