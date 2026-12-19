#include "gotname.hpp"
#include <oxenc/bt_serialize.h>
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

  bool
  GotNameMessage::BEncode(std::span<byte_t>& buf) const
  {
    const std::string nonce((const char*)result.nonce.data(), result.nonce.size());
    const auto data = oxenc::bt_serialize(
        oxenc::bt_dict{{"A", "M"sv}, {"D", result.ciphertext}, {"N", nonce}, {"T", TxID}});
    return llarp::span_write(buf, data.begin(), data.end());
  }

  bool
  GotNameMessage::DecodeKey(std::span<const byte_t> key, std::span<const byte_t>& val)
  {
    if (llarp::span_starts_with(key, "D"))
    {
      std::span<const byte_t> str{};
      if (not bencode_read_string(val, str))
        return false;
      if (str.size() > NameSizeLimit)
        return false;
      result.ciphertext.resize(str.size());
      std::ranges::copy(str, result.ciphertext.data());
      return true;
    }
    if (llarp::span_starts_with(key, "N"))
    {
      std::span<const byte_t> str{};
      if (not bencode_read_string(val, str))
        return false;
      if (str.size() != result.nonce.size())
        return false;
      AssignPtr{result.nonce} = str.data();
      return true;
    }
    if (llarp::span_starts_with(key, "T"))
    {
      return bencode_read_integer(val, &TxID);
    }
    return bencode_discard(val);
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
