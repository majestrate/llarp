#include <llarp/encoding/bt_value_producer.hpp>

namespace llarp::detail
{
  dict_appender::dict_appender(bt_dict_producer& out, std::string_view key) : out{out}, key{key}
  {}

  void
  dict_appender::operator()(const bt_dict& d)
  {
    auto subdict = out.append_dict(key);
    serialize_dict(subdict, d);
  }

  void
  dict_appender::operator()(const bt_list& l)
  {
    auto sublist = out.append_list(key);
    serialize_list(sublist, l);
  }

  list_appender::list_appender(bt_list_producer& out) : out{out}
  {}

  void
  list_appender::operator()(const bt_dict& d)
  {
    auto subdict = out.append_dict();
    serialize_dict(subdict, d);
  }

  void
  list_appender::operator()(const bt_list& l)
  {
    auto sublist = out.append_list();
    serialize_list(sublist, l);
  }

  void
  serialize_dict(bt_dict_producer& out, const bt_dict& d)
  {
    for (const auto& [k, v] : d)
      var::visit(dict_appender{out, k}, static_cast<const bt_variant&>(v));
  }

  void
  serialize_list(bt_list_producer& out, const bt_list& l)
  {
    for (auto& val : l)
      var::visit(list_appender{out}, static_cast<const bt_variant&>(val));
  }
}  // namespace llarp::detail

namespace llarp
{

  template <>
  void
  bt_list_producer::append_bt(const bt_dict& bt)
  {
    auto subdict = append_dict();
    detail::serialize_dict(subdict, bt);
  }

  template <>
  void
  bt_list_producer::append_bt(const bt_list& bt)
  {
    auto sublist = append_list();
    detail::serialize_list(sublist, bt);
  }

  template <>
  void
  bt_list_producer::append_bt(const bt_value& bt)
  {
    var::visit(detail::list_appender{*this}, static_cast<const bt_variant&>(bt));
  }

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_dict& bt)
  {
    auto subdict = append_dict(key);
    detail::serialize_dict(subdict, bt);
  }

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_list& bt)
  {
    auto sublist = append_list(key);
    detail::serialize_list(sublist, bt);
  }

  template <>
  void
  bt_dict_producer::append_bt(std::string_view key, const bt_value& bt)
  {
    var::visit(detail::dict_appender{*this, key}, static_cast<const bt_variant&>(bt));
  }
}  // namespace llarp
