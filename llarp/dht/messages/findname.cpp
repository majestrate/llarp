#include <llarp/util/alloc.h>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/gotname.hpp>
#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/dht_message.hpp>

namespace llarp::dht
{
  FindNameMessage::FindNameMessage(const Key_t& from, Key_t namehash, uint64_t txid)
      : MessageHeader(from), NameHash(std::move(namehash)), TxID(txid)
  {}

  runtime::Task<bool>
  HandleMessage(const FindNameMessage& msg, llarp_dht_context* dht, std::vector<Message>& replies)
  {
    auto r = dht->impl->GetRouter();
    if (msg.pathID.IsZero() or not r->IsServiceNode())
      co_return false;

    // opennet case.
    replies.emplace_back(GotNameMessage(dht::Key_t{}, msg.TxID, service::EncryptedName{}));
    co_return true;
  }
}  // namespace llarp::dht
