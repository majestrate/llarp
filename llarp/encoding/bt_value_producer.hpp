#pragma once

#include <type_traits>

#include <llarp/encoding/bt_producer.hpp>
#include <llarp/encoding/bt_value.hpp>
#include <llarp/encoding/variant.hpp>

/// This header provides the implementations of append_bt(bt_value/bt_list/bt_dict) for
/// bt_serialize.  (It is optional to avoid unnecessary includes when not wanted).

namespace llarp::detail
{
  void
  serialize_list(bt_list_producer& out, const bt_list& l);
  void
  serialize_dict(bt_dict_producer& out, const bt_dict& l);

  struct dict_appender
  {
    bt_dict_producer& out;
    std::string_view key;
    dict_appender(bt_dict_producer& out, std::string_view key);

    void
    operator()(const bt_dict& d);
    void
    operator()(const bt_list& l);
    template <typename T>
    void
    operator()(const T& other)
    {
      out.append(key, other);
    }
  };

  struct list_appender
  {
    bt_list_producer& out;
    explicit list_appender(bt_list_producer& out);

    void
    operator()(const bt_dict& d);
    void
    operator()(const bt_list& l);
    template <typename T>
    void
    operator()(const T& other)
    {
      out.append(other);
    }
  };

  void
  serialize_dict(bt_dict_producer& out, const bt_dict& d);

  void
  serialize_list(bt_list_producer& out, const bt_list& l);
}  // namespace llarp::detail

namespace llarp
{

  template <>
  void
  bt_list_producer::append_bt(const bt_dict& bt);

  template <>
  void
  bt_list_producer::append_bt(const bt_list& bt);

  template <>
  void
  bt_list_producer::append_bt(const bt_value& bt);

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_dict& bt);

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_list& bt);

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_value& bt);
}  // namespace llarp
