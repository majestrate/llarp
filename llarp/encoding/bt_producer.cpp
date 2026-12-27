#include <llarp/encoding/bt_producer.hpp>

namespace llarp
{
  bt_list_producer::bt_list_producer(bt_list_producer* parent, char prefix)
      : data{parent}, out{parent->out}, from{parent->next}
  {
    parent->has_child = true;
    const auto b = static_cast<byte_t>(prefix);
    buffer_append({&b, 1});
    append_intermediate_ends();
    for (; parent; parent = parent->parent())
      parent->next++;
  }

  bt_list_producer::bt_list_producer(bt_dict_producer* parent, char prefix)
      : bt_list_producer{static_cast<bt_list_producer*>(parent), prefix}
  {
    data = parent;
  }

  bt_list_producer::bt_list_producer(bt_list_producer&& other)  // NOLINT(bugprone-exception-escape)
      : data{std::move(other.data)}
      , out{std::holds_alternative<output>(data) ? std::get<output>(data) : other.out}
      , from{other.from}
      , next{other.next}
  {
    if (other.has_child)
      throw std::logic_error{"Cannot move bt_list/dict_producer with active sublists/subdicts"};
    var::visit(
        [](auto& x) {
          if constexpr (!std::is_same_v<output&, decltype(x)>)
            x = nullptr;
        },
        other.data);
  }

  bt_list_producer*
  bt_list_producer::parent()
  {
    if (auto* parent = std::get_if<bt_list_producer*>(&data))
      return *parent;
    if (auto* parent = std::get_if<bt_dict_producer*>(&data))
      return static_cast<bt_list_producer*>(*parent);
    return nullptr;
  }

  void
  bt_list_producer::buffer_append(std::span<const byte_t> d)
  {
    if (auto* s = std::get_if<std::string>(&out))
    {
      s->resize(next);  // Truncate any trailing e's
      s->append(reinterpret_cast<const char*>(d.data()), d.size());
    }
    else
    {
      auto* bs = std::get_if<buf_span>(&out);
      assert(bs);
      size_t avail = std::distance(bs->init + next, bs->end);
      if (d.size() > avail)
        throw std::length_error{"Cannot write bt_producer: buffer size exceeded"};
      std::ranges::transform(d, bs->init + next, [](byte_t b) { return static_cast<char>(b); });
    }
    for (auto* p = this; p; p = p->parent())
      p->next += d.size();
  }

  void
  bt_list_producer::append_intermediate_ends()
  {
    size_t count = 0;
    for (auto* p = this; p; p = p->parent())
      count++;

    if (auto* s = std::get_if<std::string>(&out))
      s->append(count, 'e');
    else
    {
      auto* bs = std::get_if<buf_span>(&out);
      assert(bs);
      const auto avail = static_cast<size_t>(std::distance(bs->init + next, bs->end));
      if (count > avail)
        throw std::length_error{"Cannot write bt_producer: buffer size exceeded"};
      auto* begin = bs->init + next;
      std::fill_n(begin, count, 'e');
    }
  }

  bt_list_producer::~bt_list_producer()
  {
    auto* p = parent();
    if (!p)
      return;
    assert(!has_child);
    assert(p->has_child);
    p->has_child = false;
  }

  bt_list_producer::bt_list_producer(char* begin, char* end, char prefix)
      : data{buf_span{.init = begin, .end = end}}
      , out{*std::get_if<output>(&data)}
      , from{0}
      , next{0}
  {
    const auto b = static_cast<byte_t>(prefix);
    buffer_append({&b, 1});
    append_intermediate_ends();
  }

  bt_list_producer::bt_list_producer(char prefix, size_t reserve)
      : data{std::string{}}, out{*std::get_if<output>(&data)}, from{0}, next{0}
  {
    if (reserve > 0)
      std::get_if<std::string>(&out)->reserve(reserve);
    const auto b = static_cast<byte_t>(prefix);
    buffer_append({&b, 1});
    append_intermediate_ends();
  }

  bt_list_producer
  bt_list_producer::append_list()
  {
    if (has_child)
      throw std::logic_error{"Cannot call append_list while another nested list/dict is active"};
    return bt_list_producer{this};
  }

  bt_dict_producer
  bt_list_producer::append_dict()
  {
    if (has_child)
      throw std::logic_error{"Cannot call append_dict while another nested list/dict is active"};
    return bt_dict_producer{this};
  }

  void
  bt_list_producer::append_impl(std::span<const byte_t> s)
  {
    std::array<char, 21> buf{};  // length + ':'
    auto* ptr = write_integer(s.size(), buf.data());
    *ptr++ = ':';
    buffer_append(
        {reinterpret_cast<const byte_t*>(buf.data()), static_cast<size_t>(ptr - buf.data())});
    buffer_append(s);
  }

  bt_list_producer::bt_list_producer(char* begin, char* end) : bt_list_producer{begin, end, 'l'}
  {}

  bt_list_producer::bt_list_producer(char* begin, size_t len)
      : bt_list_producer{begin, begin + len, 'l'}
  {}

  bt_list_producer::bt_list_producer(size_t reserve) : bt_list_producer{'l', reserve}
  {}

  std::string
  bt_list_producer::str() &&
  {
    if (parent())
      throw std::logic_error{"Cannot call bt_producer .str() on a sublist/subdict"};
    auto* s = std::get_if<std::string>(&out);
    if (!s)
      throw std::logic_error{"Cannot call bt_producer .str() when using an external buffer"};

    std::string ret;
    ret.swap(*s);
    // Leave behind an empty producer
    *s += ret[0];
    *s += 'e';
    next = 1;
    return ret;
  }

  const std::string&
  bt_list_producer::str_ref()
  {
    if (auto* p = parent())
      return p->str_ref();
    if (auto* s = std::get_if<std::string>(&out))
      return *s;
    throw std::logic_error{"Cannot call bt_producer .str_ref() when using an external buffer"};
  }

  void
  bt_list_producer::reserve(size_t new_cap)
  {
    if (auto* p = parent())
      return p->reserve(new_cap);
    if (auto* s = std::get_if<std::string>(&out))
      s->reserve(new_cap);
  }

  const char*
  bt_list_producer::end() const
  {
    if (auto* s = std::get_if<std::string>(&out))
      return s->data() + next + 1;
    auto* bs = std::get_if<buf_span>(&out);
    assert(bs);
    return bs->init + next + 1;
  }

#ifndef NDEBUG
  void
  bt_dict_producer::check_incrementing_key(std::string_view this_key)
  {
    assert(last_key.empty() || this_key > last_key);
    last_key = this_key;
  }
#endif

  bt_dict_producer::bt_dict_producer(char* begin, char* end) : bt_list_producer{begin, end, 'd'}
  {}

  bt_dict_producer::bt_dict_producer(char* begin, size_t len)
      : bt_list_producer{begin, begin + len, 'd'}
  {}

  bt_dict_producer::bt_dict_producer(size_t reserve) : bt_list_producer{'d', reserve}
  {}

  std::string
  bt_dict_producer::str() &&
  {
#ifndef NDEBUG
    last_key = {};
#endif
    return std::move(*this).bt_list_producer::str();
  }

  const std::string&
  bt_dict_producer::str_ref()
  {
    return bt_list_producer::str_ref();
  }

  void
  bt_dict_producer::reserve(size_t new_cap)
  {
    bt_list_producer::reserve(new_cap);
  }

  const char*
  bt_dict_producer::end() const
  {
    return bt_list_producer::end();
  }

  bt_dict_producer
  bt_dict_producer::append_dict(std::string_view key)
  {
    if (has_child)
      throw std::logic_error{"Cannot call append_dict while another nested list/dict is active"};
    check_incrementing_key(key);
    append_impl(key);
    return bt_dict_producer{this};
  }

  bt_list_producer
  bt_dict_producer::append_list(std::string_view key)
  {
    if (has_child)
      throw std::logic_error{"Cannot call append_list while another nested list/dict is active"};
    check_incrementing_key(key);
    append_impl(key);
    return bt_list_producer{this};
  }

  bt_dict_producer::bt_dict_producer(bt_list_producer* parent) : bt_list_producer{parent, 'd'}
  {}

  bt_dict_producer::bt_dict_producer(bt_dict_producer* parent) : bt_list_producer{parent, 'd'}
  {}
}  // namespace llarp
