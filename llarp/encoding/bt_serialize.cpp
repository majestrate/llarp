#include <llarp/encoding/bt_serialize.hpp>

namespace llarp
{
  bt_value
  bt_get(std::span<const byte_t> s)
  {
    return bt_deserialize<bt_value>(s);
  }

  bt_list_consumer::bt_list_consumer(std::span<const byte_t> data, load_tag) : data{data}
  {}

  bt_list_consumer::bt_list_consumer(std::span<const byte_t> data_)
      : bt_list_consumer{data_, load_tag{}}
  {
    if (data.empty())
      throw std::runtime_error{"Cannot create a bt_list_consumer with an empty span"};
    if (data.size() < 2 || static_cast<char>(data[0]) != 'l')
      throw std::runtime_error{"Cannot create a bt_list_consumer with non-list data"};
    data = data.subspan(1);
  }

  bool
  bt_list_consumer::is_finished() const
  {
    return !data.empty() && static_cast<char>(data.front()) == 'e';
  }

  bool
  bt_list_consumer::is_string() const
  {
    if (data.empty())
      return false;
    const auto c = static_cast<char>(data.front());
    return c >= '0' && c <= '9';
  }

  bool
  bt_list_consumer::is_integer() const
  {
    return !data.empty() && static_cast<char>(data.front()) == 'i';
  }

  bool
  bt_list_consumer::is_negative_integer() const
  {
    return is_integer() && data.size() >= 2 && static_cast<char>(data[1]) == '-';
  }

  bool
  bt_list_consumer::is_unsigned_integer() const
  {
    if (!is_integer() || data.size() < 2)
      return false;
    const auto c = static_cast<char>(data[1]);
    return c >= '0' && c <= '9';
  }

  bool
  bt_list_consumer::is_list() const
  {
    return !data.empty() && static_cast<char>(data.front()) == 'l';
  }

  bool
  bt_list_consumer::is_dict() const
  {
    return !data.empty() && static_cast<char>(data.front()) == 'd';
  }

  std::span<const byte_t>
  bt_list_consumer::consume_bytespan()
  {
    if (data.empty())
      throw bt_deserialize_invalid{"expected a string, but reached end of data"};
    if (!is_string())
      throw bt_deserialize_invalid_type{
          "expected a string, but found "s + static_cast<char>(data.front())};
    std::span<const byte_t> result;
    detail::bt_deserialize<std::span<const byte_t>>{}(data, result);
    return result;
  }

  bt_list_consumer
  bt_list_consumer::consume_list_consumer()
  {
    return consume_list_data();
  }

  bt_dict_consumer
  bt_list_consumer::consume_dict_consumer()
  {
    return consume_dict_data();
  }

  size_t
  bt_list_consumer::consumed_bytes() const
  {
    return static_cast<size_t>(data.data() - start);
  }

  void
  bt_list_consumer::consume_end()
  {
    while (not is_finished())
    {
      if (data.empty())
        throw bt_deserialize_invalid{"missing list terminator"};
      skip_value();
    }
    data = data.subspan(1);
  }

  void
  bt_list_consumer::skip_value_impl(size_t depth)
  {
    if (depth > bt_max_recursion_depth)
      throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
    if (is_string())
      consume_bytespan();
    else if (is_integer())
      detail::bt_deserialize_integer(data);
    else if (is_list())
      consume_list_data_impl<byte_t>(depth);
    else if (is_dict())
      consume_dict_data_impl<byte_t>(depth);
    else
      throw bt_deserialize_invalid_type{"next bt value has unknown type"};
  }

  void
  bt_list_consumer::skip_value()
  {
    skip_value_impl(0);
  }

  void
  bt_list_consumer::finish()
  {
    while (!is_finished())
    {
      if (data.empty())
        throw bt_deserialize_invalid{"missing list terminator"};
      skip_value();
    }

    // If we consumed the entire buffer we should have only the terminating 'e' left (and
    // `is_finished()` already checked that it is in fact an `e`).
    if (data.size() != 1)
      throw bt_deserialize_invalid{"List finished without consuming the entire buffer"};
  }

  bool
  bt_dict_consumer::consume_key()
  {
    if (key_.data())
      return true;
    if (data.empty())
      throw bt_deserialize_invalid_type{"expected a key or dict end, found end of string"};
    if (static_cast<char>(data[0]) == 'e')
      return false;
    const auto key_bytes = bt_list_consumer::consume_bytespan();
    key_ = {reinterpret_cast<const char*>(key_bytes.data()), key_bytes.size()};
    if (data.empty() || static_cast<char>(data[0]) == 'e')
      throw bt_deserialize_invalid{"dict key isn't followed by a value"};
    return true;
  }

  std::string_view
  bt_dict_consumer::flush_key()
  {
    std::string_view k;
    k.swap(key_);
    return k;
  }

  bt_dict_consumer::bt_dict_consumer(std::span<const byte_t> data_)
      : bt_list_consumer{data_, load_tag{}}
  {
    if (data.empty())
      throw std::runtime_error{"Cannot create a bt_dict_consumer with an empty span"};
    if (data.size() < 2 || static_cast<char>(data[0]) != 'd')
      throw std::runtime_error{"Cannot create a bt_dict_consumer with non-dict data"};
    data = data.subspan(1);
  }

  bool
  bt_dict_consumer::is_finished()
  {
    return !consume_key() && !data.empty() && static_cast<char>(data.front()) == 'e';
  }

  bt_dict_consumer::
  operator bool()
  {
    return !is_finished();
  }

  bool
  bt_dict_consumer::is_string()
  {
    if (!consume_key())
      return false;
    const auto c = static_cast<char>(data.front());
    return c >= '0' && c <= '9';
  }

  bool
  bt_dict_consumer::is_integer()
  {
    return consume_key() && static_cast<char>(data.front()) == 'i';
  }

  bool
  bt_dict_consumer::is_negative_integer()
  {
    return is_integer() && data.size() >= 2 && static_cast<char>(data[1]) == '-';
  }

  bool
  bt_dict_consumer::is_unsigned_integer()
  {
    if (!is_integer() || data.size() < 2)
      return false;
    const auto c = static_cast<char>(data[1]);
    return c >= '0' && c <= '9';
  }

  bool
  bt_dict_consumer::is_list()
  {
    return consume_key() && static_cast<char>(data.front()) == 'l';
  }

  bool
  bt_dict_consumer::is_dict()
  {
    return consume_key() && static_cast<char>(data.front()) == 'd';
  }

  std::string_view
  bt_dict_consumer::key()
  {
    if (!consume_key())
      throw bt_deserialize_invalid{"Cannot access next key: at the end of the dict"};
    return key_;
  }

  std::pair<std::string_view, std::string_view>
  bt_dict_consumer::peek_string() const
  {
    auto copy = *this;
    return copy.next_string();
  }

  std::pair<std::string_view, std::span<const byte_t>>
  bt_dict_consumer::next_span()
  {
    if (!is_string())
      throw bt_deserialize_invalid_type{
          "expected a string, but found "s + static_cast<char>(data.front())};
    std::pair<std::string_view, std::span<const byte_t>> ret;
    ret.second = bt_list_consumer::consume_bytespan();
    ret.first = flush_key();
    return ret;
  }

  std::pair<std::string_view, bt_list_consumer>
  bt_dict_consumer::next_list_consumer()
  {
    return next_list_data();
  }

  std::pair<std::string_view, bt_dict_consumer>
  bt_dict_consumer::next_dict_consumer()
  {
    return next_dict_data();
  }

  bool
  bt_dict_consumer::skip_until(std::string_view find)
  {
    while (consume_key())
    {
      if (key_ < find)
      {
        flush_key();
        skip_value();
      }
      else
      {
        return key_ == find;
      }
    }
    return false;
  }

  void
  bt_dict_consumer::required(std::string_view find)
  {
    if (!skip_until(find))
      throw std::out_of_range{"Key " + std::string{find} + " not found!"};
  }

  std::span<const byte_t>
  bt_dict_consumer::consume_bytespan()
  {
    return next_span().second;
  }

  bt_list_consumer
  bt_dict_consumer::consume_list_consumer()
  {
    return consume_list_data();
  }

  bt_dict_consumer
  bt_dict_consumer::consume_dict_consumer()
  {
    return consume_dict_data();
  }

  size_t
  bt_dict_consumer::consumed_bytes() const
  {
    return static_cast<size_t>(data.data() - start);
  }

  void
  bt_dict_consumer::consume_end()
  {
    while (not is_finished())
    {
      flush_key();
      skip_value();
    }
    if (data.empty() or static_cast<char>(data.front()) != 'e')
      throw bt_deserialize_invalid{"missing dict terminator"};
    data = data.subspan(1);
  }

  void
  bt_dict_consumer::finish()
  {
    while (!is_finished())
    {
      flush_key();
      skip_value();
    }
    // If we consumed the entire buffer we should have only the terminating 'e' left (and
    // `is_finished()` already checked that it is in fact an `e`).
    if (data.size() != 1)
      throw bt_deserialize_invalid{"Dict finished without consuming the entire buffer"};
  }

  std::tuple<std::string_view, std::span<const byte_t>, std::span<const byte_t>>
  bt_dict_consumer::next_signature()
  {
    std::tuple<std::string_view, std::span<const byte_t>, std::span<const byte_t>> ret;
    auto& [k, msg, sig] = ret;
    // Figuring out `msg` gets a little complicated.
    //
    // It would be easier if we knew that the key hadn't yet been consumed, because then we
    // could just get the message from `start` to our current position, but we have no guarantee
    // of that (because the user might have called something like is_string() that has already
    // consumed the key), so we can't rely on it and we have to back up over what the encoded
    // key size would have been.
    //
    // So start out by always getting the key so we have only one case to deal with:
    k = key();

    // What we need for msg is from `start` and ending at the beginning of `LMN:somekey`, where
    // LMN is some base-10 integer, but `data.data()` currently points at the *end* of that
    // value.  So first we can back up over the key value itself, the `:`, and the last digit
    // (`N`):
    const byte_t* msgend = data.data() - k.size() - 2;

    // But in case this is a long key, we might need to back up over more digits (L, M):
    for (size_t x = k.size(); x >= 10; x /= 10)
      msgend--;

    msg = {start, static_cast<size_t>(msgend - start)};
    sig = consume_bytespan();

    return ret;
  }
}  // namespace llarp

namespace llarp::detail
{
  using namespace std::literals;

  uint64_t
  extract_unsigned(std::span<const byte_t>&& s)
  {
    return extract_unsigned(s);
  }

  void
  bt_need_more(std::span<const byte_t> s)
  {
    if (s.empty())
      throw bt_deserialize_invalid{"Unexpected end of string while deserializing"};
  }

  /// Reads digits into an unsigned 64-bit int.
  uint64_t
  extract_unsigned(std::span<const byte_t>& s)
  {
    uint64_t uval = 0;
    bool once = false;
    bool leading_zero = false;
    while (!s.empty() && (static_cast<char>(s[0]) >= '0' && static_cast<char>(s[0]) <= '9'))
    {
      if (leading_zero)
        throw bt_deserialize_invalid{"Integer deserialization failed: leading zero not allowed"};
      const auto digit = static_cast<uint64_t>(static_cast<char>(s[0]) - '0');
      if (!once && digit == 0)
        leading_zero = true;
      once = true;
      if (uval > (std::numeric_limits<uint64_t>::max() - digit) / 10)
        throw bt_deserialize_invalid(
            "Integer deserialization failed: value is too large for a 64-bit int");
      uval = uval * 10 + digit;
      s = s.subspan(1);
    }
    if (!once)
      throw bt_deserialize_invalid{"Expected 0-9 was not found"};
    return uval;
  }

  void
  bt_serialize<std::span<const byte_t>>::operator()(std::ostream& os, std::span<const byte_t> val)
  {
    os << val.size();
    os.put(':');
    os.write(reinterpret_cast<const char*>(val.data()), static_cast<std::streamsize>(val.size()));
  }

  void
  bt_deserialize<std::span<const byte_t>>::operator()(
      std::span<const byte_t>& s, std::span<const byte_t>& val)
  {
    if (s.size() < 2)
      throw bt_deserialize_invalid{"Deserialize failed: given data is not an bt-encoded string"};
    if (static_cast<char>(s[0]) < '0' || static_cast<char>(s[0]) > '9')
      throw bt_deserialize_invalid_type{
          "Expected 0-9 but found '"s + static_cast<char>(s[0]) + "'"};
    auto next = s;
    const uint64_t raw_len = extract_unsigned(next);
    if (next.empty() || static_cast<char>(next[0]) != ':')
      throw bt_deserialize_invalid{"Did not find expected ':' during string deserialization"};
    next = next.subspan(1);

    if (raw_len > next.size())
      throw bt_deserialize_invalid{
          "String deserialization failed: encoded string length is longer than the "
          "serialized data"};

    const auto len = static_cast<size_t>(raw_len);
    val = next.subspan(0, len);
    s = next.subspan(len);
  }

  void
  bt_serialize<std::string>::operator()(std::ostream& os, const std::string& val)
  {
    bt_serialize<std::span<const byte_t>>{}(
        os, {reinterpret_cast<const byte_t*>(val.data()), val.size()});
  }

  void
  bt_deserialize<std::string>::operator()(std::span<const byte_t>& s, std::string& val)
  {
    std::span<const byte_t> bytes;
    bt_deserialize<std::span<const byte_t>>{}(s, bytes);
    val = {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
  }

  void
  bt_serialize<char*>::operator()(std::ostream& os, const char* str)
  {
    bt_serialize<std::span<const byte_t>>{}(
        os, {reinterpret_cast<const byte_t*>(str), std::strlen(str)});
  }

  // Check that we are on a 2's complement architecture.
  static_assert(
      std::numeric_limits<int64_t>::min() + std::numeric_limits<int64_t>::max() == -1
          && static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + uint64_t{1}
              == (uint64_t{1} << 63u),
      "Non 2s-complement architecture not supported!");

  std::pair<some64, bool>
  bt_deserialize_integer(std::span<const byte_t>& s)
  {
    // Smallest possible encoded integer is 3 chars: "i0e"
    if (s.size() < 3)
      throw bt_deserialize_invalid(
          "Deserialization failed: end of string found where integer expected");
    if (static_cast<char>(s[0]) != 'i')
      throw bt_deserialize_invalid_type(
          "Deserialization failed: expected 'i', found '"s + static_cast<char>(s[0]) + '\'');
    s = s.subspan(1);
    std::pair<some64, bool> result;
    auto& [val, negative] = result;
    if (static_cast<char>(s[0]) == '-')
    {
      negative = true;
      s = s.subspan(1);
      val.u64 = extract_unsigned(s);
      if (val.u64 == 0)
        throw bt_deserialize_invalid(
            "Deserialization of integer failed: negative zero is not allowed");
      if (val.u64 > (uint64_t{1} << 63u))
        throw bt_deserialize_invalid(
            "Deserialization of integer failed: negative integer value is too large "
            "for a 64-bit signed int");
      val.i64 = (val.u64 == (uint64_t{1} << 63u)) ? std::numeric_limits<int64_t>::min()
                                                  : -static_cast<int64_t>(val.u64);
    }
    else
    {
      val.u64 = extract_unsigned(s);
    }

    if (s.empty())
      throw bt_deserialize_invalid(
          "Integer deserialization failed: encountered end of string before integer was "
          "finished");
    if (static_cast<char>(s[0]) != 'e')
      throw bt_deserialize_invalid(
          "Integer deserialization failed: expected digit or 'e', found '"s
          + static_cast<char>(s[0]) + '\'');
    s = s.subspan(1);

    return result;
  }

  void
  bt_deserialize<bt_value>::operator()(std::span<const byte_t>& s, bt_value& val, size_t depth)
  {
    if (depth > bt_max_recursion_depth)
      throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
    if (s.size() < 2)
      throw bt_deserialize_invalid(
          "Deserialization failed: end of string found where bt-encoded value expected");

    switch (static_cast<char>(s[0]))
    {
      case 'd':
      {
        bt_dict dict;
        bt_deserialize<bt_dict>{}(s, dict, depth);
        val = std::move(dict);
        break;
      }
      case 'l':
      {
        bt_list list;
        bt_deserialize<bt_list>{}(s, list, depth);
        val = std::move(list);
        break;
      }
      case 'i':
      {
        auto [v, negative] = bt_deserialize_integer(s);
        if (negative)
          val = v.i64;
        else
          val = v.u64;
        break;
      }
      case '0':
      case '1':
      case '2':
      case '3':
      case '4':
      case '5':
      case '6':
      case '7':
      case '8':
      case '9':
      {
        std::string str;
        bt_deserialize<std::string>{}(s, str);
        val = std::move(str);
        break;
      }
      default:
        throw bt_deserialize_invalid(
            "Deserialize failed: encountered invalid value '"s + static_cast<char>(s[0])
            + "'; expected one of [0-9idl]");
    }
  }
}  // namespace llarp::detail
