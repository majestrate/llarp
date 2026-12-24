#pragma once
#include <llarp/util/aligned.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/bencode.h>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/mem.hpp>

#include <algorithm>
#include <type_traits>

namespace llarp
{

  template <typename List_t>
  bool
  BEncodeReadList(List_t& result, std::span<const byte_t>& buf);

  inline bool
  BEncodeWriteDictMsgType(std::span<byte_t>& buf, const char* k, const char* t)
  {
    return bencode_write_bytestring(buf, k, 1) && bencode_write_bytestring(buf, t, 1);
  }

  template <typename Obj_t>
  bool
  BEncodeWriteDictString(const char* k, const Obj_t& str, std::span<byte_t>& buf)
  {
    return bencode_write_bytestring(buf, k, 1)
        && bencode_write_bytestring(buf, str.data(), str.size());
  }

  template <typename Obj_t>
  bool
  BEncodeWriteDictEntry(const char* k, const Obj_t& o, std::span<byte_t>& buf)
  {
    if (not bencode_write_bytestring(buf, k, 1))
      return false;
    if constexpr (llarp::is_std_array<Obj_t>)
      return bencode_write_bytestring(buf, o.data(), o.size());
    else
      return o.BEncode(buf);
  }

  template <typename Int_t>
  bool
  BEncodeWriteDictInt(const char* k, const Int_t& i, std::span<byte_t>& buf)
  {
    if (!bencode_write_bytestring(buf, k, 1))
      return false;
    if constexpr (std::is_enum_v<Int_t>)
      return bencode_write_uint64(buf, static_cast<std::underlying_type_t<Int_t>>(i));
    else
      return bencode_write_uint64(buf, i);
  }

  template <typename List_t>
  bool
  BEncodeMaybeReadDictList(
      const char* k,
      List_t& item,
      bool& read,
      std::span<const byte_t> key,
      std::span<const byte_t>& buf)
  {
    if (span_starts_with(key, k))
    {
      if (!BEncodeReadList(item, buf))
      {
        return false;
      }
      read = true;
    }
    return true;
  }

}  // namespace llarp

namespace llarp::bencode_detail
{
  extern const log::CategoryLogger_ptr logcat;
}

namespace llarp
{
  template <typename Item_t>
  bool
  BEncodeMaybeReadDictEntry(
      const char* k,
      Item_t& item,
      bool& read,
      std::span<const byte_t> key,
      std::span<const byte_t>& buf)
  {
    if (span_starts_with(key, k))
    {
      if constexpr (llarp::is_std_array<Item_t>)
      {
        std::span<const byte_t> str{};
        if (not bencode_read_string(buf, str))
          return false;
        if (str.size() != item.size())
          return false;
        std::ranges::copy(str, item.begin());
      }
      else
      {
        if (not item.BDecode(buf))
        {
          log::warning(
              bencode_detail::logcat, "failed to decode key {} for entry in dict", std::string{k});

          return false;
        }
      }
      read = true;
    }
    return true;
  }

  template <typename Int_t>
  bool
  BEncodeMaybeReadDictInt(
      const char* k,
      Int_t& i,
      bool& read,
      std::span<const byte_t> key,
      std::span<const byte_t>& buf)
  {
    if (span_starts_with(key, k))
    {
      uint64_t read_i;
      if (!bencode_read_integer(buf, &read_i))
      {
        log::warning(
            bencode_detail::logcat, "failed to decode key {} for integer in dict", std::string{k});
        return false;
      }

      i = static_cast<Int_t>(read_i);
      read = true;
    }
    return true;
  }

  /// If the key matches, reads in the version and ensures that it equals the
  /// expected version
  template <typename Item_t>
  bool
  BEncodeMaybeVerifyVersion(
      const char* k,
      Item_t& item,
      uint64_t expect,
      bool& read,
      std::span<const byte_t> key,
      std::span<const byte_t>& buf)
  {
    if (span_starts_with(key, k))
    {
      if (!bencode_read_integer(buf, &item))
        return false;
      read = item == expect;
    }
    return true;
  }

  template <typename List_t>
  bool
  BEncodeWriteDictBEncodeList(const char* k, const List_t& l, std::span<byte_t>& buf)
  {
    if (!bencode_write_bytestring(buf, k, 1))
      return false;
    if (!bencode_start_list(buf))
      return false;

    for (const auto& item : l)
      if (!item->BEncode(buf))
        return false;
    return bencode_end(buf);
  }

  template <typename Array>
  bool
  BEncodeWriteDictArray(const char* k, const Array& array, std::span<byte_t>& buf)
  {
    if (!bencode_write_bytestring(buf, k, 1))
      return false;
    if (!bencode_start_list(buf))
      return false;

    for (size_t idx = 0; idx < array.size(); ++idx)
      if (!array[idx].BEncode(buf))
        return false;
    return bencode_end(buf);
  }

  template <typename Iter>
  bool
  BEncodeWriteList(Iter itr, Iter end, std::span<byte_t>& buf)
  {
    if (not bencode_start_list(buf))
      return false;
    while (itr != end)
    {
      if (not itr->BEncode(buf))
        return false;
      ++itr;
    }
    return bencode_end(buf);
  }

  template <typename Sink>
  bool
  bencode_read_dict(Sink&& sink, std::span<const byte_t>& buffer)
  {
    if (buffer.size() < 2)  // minimum case is 'de'
      return false;
    if (buffer.front() != 'd')  // ensure is a dictionary
      return false;
    buffer = buffer.subspan(1);
    while (!buffer.empty() && buffer.front() != 'e')
    {
      std::span<const byte_t> strbuf;  // temporary buffer for current element
      if (bencode_read_string(buffer, strbuf))
      {
        if (!sink(buffer, &strbuf))  // check for early abort
          return false;
      }
      else
        return false;
    }

    if (buffer.empty() || buffer.front() != 'e')
    {
      log::warning(bencode_detail::logcat, "reading dict not ending in 'e'");
      // make sure we're at dictionary end
      return false;
    }
    buffer = buffer.subspan(1);
    return sink(buffer, nullptr);
  }

  template <typename Sink>
  bool
  bencode_decode_dict(Sink&& sink, std::span<const byte_t>& buff)
  {
    return bencode_read_dict(
        [&sink](std::span<const byte_t>& buffer, const std::span<const byte_t>* key) {
          if (key == nullptr)
            return true;
          if (sink.DecodeKey(*key, buffer))
            return true;
          log::warning(
              bencode_detail::logcat,
              "undefined key '{}' for entry in dict",
              static_cast<char>(key->front()));
          return false;
        },
        buff);
  }

  template <typename Sink>
  bool
  bencode_read_list(Sink&& sink, std::span<const byte_t>& buffer)
  {
    if (buffer.size() < 2)  // minimum case is 'le'
      return false;
    if (buffer.front() != 'l')  // ensure is a list
    {
      log::warning(
          bencode_detail::logcat,
          "bencode::bencode_read_list - expecting list got '{}'",
          static_cast<char>(buffer.front()));
      return false;
    }

    buffer = buffer.subspan(1);
    while (!buffer.empty() && buffer.front() != 'e')
    {
      if (!sink(buffer, true))  // check for early abort
        return false;
    }
    if (buffer.empty() || buffer.front() != 'e')  // make sure we're at a list end
      return false;
    buffer = buffer.subspan(1);
    return sink(buffer, false);
  }

  template <typename Array>
  bool
  BEncodeReadArray(Array& array, std::span<const byte_t>& buf)
  {
    size_t idx = 0;
    return bencode_read_list(
        [&array, &idx](std::span<const byte_t>& buffer, bool has) {
          if (has)
          {
            if (idx >= array.size())
              return false;
            if (!array[idx++].BDecode(buffer))
              return false;
          }
          return true;
        },
        buf);
  }
  template <typename List_t>
  bool
  BEncodeReadList(List_t& result, std::span<const byte_t>& buf)
  {
    return bencode_read_list(
        [&result](std::span<const byte_t>& buffer, bool has) {
          if (has)
          {
            auto& ent = result.emplace_back();
            if (not ent.BDecode(buffer))
              return false;
          }
          return true;
        },
        buf);
  }

  /// read a std::set of decodable entities and deny duplicates
  template <typename Set_t>
  bool
  BEncodeReadSet(Set_t& set, std::span<const byte_t>& buffer)
  {
    return bencode_read_list(
        [&set](std::span<const byte_t>& buf, bool more) {
          if (more)
          {
            typename Set_t::value_type item;
            if (not item.BDecode(buf))
              return false;
            // deny duplicates
            return set.emplace(item).second;
          }
          return true;
        },
        buffer);
  }

  /// write an iterable container as a list
  template <typename Set_t>
  bool
  BEncodeWriteSet(const Set_t& set, std::span<byte_t>& buffer)
  {
    if (not bencode_start_list(buffer))
      return false;

    for (const auto& item : set)
    {
      if (not item.BEncode(buffer))
        return false;
    }

    return bencode_end(buffer);
  }

  template <typename List_t>
  bool
  BEncodeWriteDictList(const char* k, List_t& list, std::span<byte_t>& buf)
  {
    return bencode_write_bytestring(buf, k, 1) && BEncodeWriteList(list.begin(), list.end(), buf);
  }

  template <size_t bufsz, typename T>
  void
  Dump(const T& val)
  {
    std::array<byte_t, bufsz> tmp;
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    if (val.BEncode(buf))
      llarp::DumpBuffer(span_consumed(storage, buf));
  }

  /// read entire file and decode its contents into t
  template <typename T>
  bool
  BDecodeReadFile(const fs::path fpath, T& t)
  {
    std::string content;
    try
    {
      content = util::slurp_file(fpath);
    }
    catch (const std::exception&)
    {
      return false;
    }
    auto buf = span_const_cast(content);
    return t.BDecode(buf);
  }

  /// bencode and write to file
  template <typename T, size_t bufsz>
  bool
  BEncodeWriteFile(const fs::path fpath, const T& t)
  {
    std::vector<byte_t> raw(bufsz);
    auto storage = std::span<byte_t>{raw};
    auto buf = storage;
    if (!t.BEncode(buf))
      return false;
    auto written = span_consumed(storage, buf);
    std::string tmp{reinterpret_cast<const char*>(written.data()), written.size()};
    try
    {
      util::dump_file(fpath, tmp);
    }
    catch (const std::exception& e)
    {
      return false;
    }
    return true;
  }

  /// seek for an int in a dict with a key k used for version
  /// set v to parsed value if found
  /// does not advance the caller's span (walks a copy of the view)
  template <typename Int_t>
  bool
  BEncodeSeekDictVersion(Int_t& v, std::span<const byte_t> buf, const byte_t k)
  {
    auto cursor = buf;
    return bencode_read_dict(
        [&v, k](std::span<const byte_t>& buffer, const std::span<const byte_t>* key) -> bool {
          if (key == nullptr)
            return true;
          if (key->size() == 1 && key->front() == k)
            return bencode_read_integer(buffer, &v);
          return bencode_discard(buffer);
        },
        cursor);
  }

}  // namespace llarp
