#pragma once

#include <algorithm>
#include <concepts>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <optional>
#include <ostream>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <llarp/encoding/bt_value.hpp>
#include <llarp/encoding/byte_type.hpp>
#include <llarp/encoding/variant.hpp>
#include <llarp/util/types.hpp>

namespace llarp
{

  using namespace std::literals;

  /** \file
   * Oxenc serialization for internal commands is very simple: we support two primitive types,
   * strings and integers, and two container types, lists and dicts with string keys.  On the wire
   * these go in BitTorrent byte encoding as described in BEP-0003
   * (https://www.bittorrent.org/beps/bep_0003.html#bencoding).
   *
   * On the C++ side, on input we allow strings, integral types, STL-like containers of these types,
   * and STL-like containers of pairs with a string first value and any of these types as second
   * value.  We also accept std::variants of these.
   *
   * One minor deviation from BEP-0003 is that we don't support serializing values that don't fit in
   * a 64-bit integer (BEP-0003 specifies arbitrary precision integers).
   *
   * On deserialization we can either deserialize into a special bt_value type supports everything
   * (with arbitrary nesting), or we can fill a container of your given type (though this fails if
   * the container isn't compatible with the deserialized data).
   *
   * There is also a stream deserialization that allows you to deserialize without needing heap
   * allocations (as long as you know the precise data structure layout).
   */

  /// Exception throw if deserialization fails
  class bt_deserialize_invalid : public std::invalid_argument
  {
    using std::invalid_argument::invalid_argument;
  };

  /// A more specific subclass that is thown if the serialization type is an initial mismatch: for
  /// example, trying deserializing an int but the next thing in input is a list.  This is not,
  /// however, thrown if the type initially looks fine but, say, a nested serialization fails.  This
  /// error will only be thrown when the input stream has not been advanced (and so can be tried for
  /// a different type).
  class bt_deserialize_invalid_type : public bt_deserialize_invalid
  {
    using bt_deserialize_invalid::bt_deserialize_invalid;
  };
  /// Maximum nesting depth allowed during recursive bt deserialization / skipping.
  inline constexpr size_t bt_max_recursion_depth = 64;
}  // namespace llarp

namespace llarp::detail
{

  /// Reads digits into an unsigned 64-bit int.
  uint64_t
  extract_unsigned(std::span<const byte_t>& s);
  // (Provide non-constant lvalue and rvalue ref functions so that we only accept explicit
  // spans but not implicitly converted ones)
  uint64_t
  extract_unsigned(std::span<const byte_t>&& s);

  // Fallback base case; we only get here if none of the partial specializations below work
  template <typename T>
  struct bt_serialize
  {
    static_assert(
        !std::is_same_v<T, T>, "Cannot serialize T: unsupported type for bt serialization");
  };

  template <typename T>
  struct bt_deserialize
  {
    static_assert(
        !std::is_same_v<T, T>, "Cannot deserialize T: unsupported type for bt deserialization");
  };

  template <typename T>
  void
  bt_deserialize_value(std::span<const byte_t>& s, T& val, size_t depth)
  {
    bt_deserialize<T> deserializer;
    if constexpr (requires { deserializer(s, val, depth); })
      deserializer(s, val, depth);
    else
      deserializer(s, val);
  }

  /// Checks that we aren't at the end of a span and throws if we are.
  void
  bt_need_more(std::span<const byte_t> s);

  union some64
  {
    int64_t i64;
    uint64_t u64;
  };

  /// Deserializes a signed or unsigned 64-bit integer from a byte span.  Sets the second bool to
  /// true iff the value read was negative, false if positive; in either case the unsigned value
  /// is return in .first.  Throws an exception if the read value doesn't fit in a int64_t (if
  /// negative) or a uint64_t (if positive).  Removes consumed bytes from the span.
  std::pair<some64, bool>
  bt_deserialize_integer(std::span<const byte_t>& s);

  /// Integer specializations
  template <std::integral T>
  struct bt_serialize<T>
  {
    static_assert(
        sizeof(T) <= sizeof(uint64_t),
        "Serialization of integers larger than uint64_t is not supported");
    void
    operator()(std::ostream& os, const T& val)
    {
      // Cast 1-byte types to a larger type to avoid iostream interpreting them as single
      // characters
      using output_type = std::
          conditional_t<(sizeof(T) > 1), T, std::conditional_t<std::is_signed_v<T>, int, unsigned>>;
      os << 'i' << static_cast<output_type>(val) << 'e';
    }
  };

  template <std::integral T>
  struct bt_deserialize<T>
  {
    void
    operator()(std::span<const byte_t>& s, T& val)
    {
      constexpr auto umax = static_cast<uint64_t>(std::numeric_limits<T>::max());
      constexpr auto smin = static_cast<int64_t>(std::numeric_limits<T>::min());

      auto [v, neg] = bt_deserialize_integer(s);

      if (std::is_signed_v<T>)
      {
        if (!neg)
        {
          if (v.u64 > umax)
            throw bt_deserialize_invalid(
                "Integer deserialization failed: found too-large value " + std::to_string(v.u64)
                + " > " + std::to_string(umax));
          val = static_cast<T>(v.u64);
        }
        else
        {
          auto& sval = v.i64;
          if (!std::is_same_v<T, int64_t> && sval < smin)
            throw bt_deserialize_invalid(
                "Integer deserialization failed: found too-low value " + std::to_string(sval)
                + " < " + std::to_string(smin));
          val = static_cast<T>(sval);
        }
      }
      else
      {
        if (neg)
          throw bt_deserialize_invalid(
              "Integer deserialization failed: found negative value -" + std::to_string(v.i64)
              + " but type is unsigned");
        if (!std::is_same_v<T, uint64_t> && v.u64 > umax)
          throw bt_deserialize_invalid(
              "Integer deserialization failed: found too-large value " + std::to_string(v.u64)
              + " > " + std::to_string(umax));
        val = static_cast<T>(v.u64);
      }
    }
  };

  extern template struct bt_deserialize<int64_t>;
  extern template struct bt_deserialize<uint64_t>;

  template <>
  struct bt_serialize<std::span<const byte_t>>
  {
    void
    operator()(std::ostream& os, std::span<const byte_t> val);
  };

  template <byte_like Char, std::size_t Extent>
  struct bt_serialize<std::span<Char, Extent>>
  {
    void
    operator()(std::ostream& os, std::span<Char, Extent> val)
    {
      bt_serialize<std::span<const byte_t>>{}(
          os, {reinterpret_cast<const byte_t*>(val.data()), val.size()});
    }
  };

  template <>
  struct bt_deserialize<std::span<const byte_t>>
  {
    void
    operator()(std::span<const byte_t>& s, std::span<const byte_t>& val);
  };

  template <byte_like Char>
    requires(!std::same_as<Char, byte_t>)
  struct bt_deserialize<std::span<const Char>>
  {
    void
    operator()(std::span<const byte_t>& s, std::span<const Char>& val)
    {
      std::span<const byte_t> bytes;
      bt_deserialize<std::span<const byte_t>>{}(s, bytes);
      val = {reinterpret_cast<const Char*>(bytes.data()), bytes.size()};
    }
  };

  /// String specialization
  template <>
  struct bt_serialize<std::string_view>
  {
    void
    operator()(std::ostream& os, std::string_view val)
    {
      bt_serialize<std::span<const byte_t>>{}(
          os, {reinterpret_cast<const byte_t*>(val.data()), val.size()});
    }
  };
  template <>
  struct bt_serialize<std::string>
  {
    void
    operator()(std::ostream& os, const std::string& val);
  };
  template <>
  struct bt_deserialize<std::string>
  {
    void
    operator()(std::span<const byte_t>& s, std::string& val);
  };

  /// char * and string literals -- we allow serialization for convenience, but not
  /// deserialization
  template <>
  struct bt_serialize<char*>
  {
    void
    operator()(std::ostream& os, const char* str);
  };
  template <size_t N>
  struct bt_serialize<char[N]>  // NOLINT(modernize-avoid-c-arrays)
  {
    void
    operator()(std::ostream& os, const char* str)
    {
      bt_serialize<std::span<const byte_t>>{}(os, {reinterpret_cast<const byte_t*>(str), N - 1});
    }
  };

  /// Determines whether the type looks like something we can insert into (using
  /// `v.insert(v.end(), x)`)
  template <typename T>
  concept is_bt_insertable =
      requires(T& v, typename T::value_type&& x) { v.insert(v.end(), std::move(x)); };

  /// Determines whether the given type looks like a compatible map (i.e. has std::string keys)
  /// that we can insert into.
  template <typename T>
  concept is_bt_output_dict_container = is_bt_insertable<T> && requires {
    typename T::value_type::first_type;
    typename T::value_type::second_type;
    requires std::same_as<std::string, std::remove_cv_t<typename T::value_type::first_type>>;
  };

  template <typename T>
  concept is_bt_input_dict_container = is_bt_output_dict_container<T>;

  // Sanity checks:
  static_assert(is_bt_input_dict_container<bt_dict>);
  static_assert(is_bt_output_dict_container<bt_dict>);

  /// Specialization for a dict-like container (such as an unordered_map).  We accept anything for
  /// a dict that is const iterable over something that looks like a pair with std::string for
  /// first value type.  The value (i.e. second element of the pair) also must be serializable.
  template <is_bt_input_dict_container T>
  struct bt_serialize<T>
  {
    using second_type = typename T::value_type::second_type;
    using ref_pair = std::reference_wrapper<const typename T::value_type>;
    void
    operator()(std::ostream& os, const T& dict)
    {
      os << 'd';
      std::vector<ref_pair> pairs;
      pairs.reserve(dict.size());
      for (const auto& pair : dict)
        pairs.emplace(pairs.end(), pair);
      std::sort(pairs.begin(), pairs.end(), [](ref_pair a, ref_pair b) {
        return a.get().first < b.get().first;
      });
      for (auto& ref : pairs)
      {
        bt_serialize<std::string>{}(os, ref.get().first);
        bt_serialize<second_type>{}(os, ref.get().second);
      }
      os << 'e';
    }
  };

  template <is_bt_output_dict_container T>
  struct bt_deserialize<T>
  {
    using second_type = typename T::value_type::second_type;
    void
    operator()(std::span<const byte_t>& s, T& dict, size_t depth = 0)
    {
      if (depth >= bt_max_recursion_depth)
        throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
      // Smallest dict is 2 bytes "de", for an empty dict.
      if (s.size() < 2)
        throw bt_deserialize_invalid(
            "Deserialization failed: end of string found where dict expected");
      if (static_cast<char>(s[0]) != 'd')
        throw bt_deserialize_invalid_type(
            "Deserialization failed: expected 'd', found '"s + static_cast<char>(s[0]) + "'"s);
      s = s.subspan(1);
      dict.clear();
      bt_deserialize<std::string> key_deserializer;

      while (!s.empty() && static_cast<char>(s[0]) != 'e')
      {
        std::string key;
        second_type val;
        key_deserializer(s, key);
        bt_deserialize_value(s, val, depth + 1);
        dict.insert(dict.end(), typename T::value_type{std::move(key), std::move(val)});
      }
      if (s.empty())
        throw bt_deserialize_invalid(
            "Deserialization failed: encountered end of string before dict was "
            "finished");
      s = s.subspan(1);  // Consume the 'e'
    }
  };

  /// Accept anything that looks iterable; value serialization validity isn't checked here (it
  /// fails via the base case static assert).
  template <typename T>
  concept is_bt_input_list_container =
      !std::same_as<T, std::string> && !std::same_as<T, std::string_view> && !is_byte_span<T>
      && !is_bt_input_dict_container<T> && requires {
           typename T::const_iterator;
           typename T::value_type;
         };

  template <typename T>
  concept is_bt_output_list_container =
      !std::same_as<T, std::string> && !is_bt_output_dict_container<T> && is_bt_insertable<T>;

  // Sanity checks:
  static_assert(is_bt_input_list_container<bt_list>);
  static_assert(is_bt_output_list_container<bt_list>);

  /// List specialization
  template <is_bt_input_list_container T>
  struct bt_serialize<T>
  {
    void
    operator()(std::ostream& os, const T& list)
    {
      os << 'l';
      for (const auto& v : list)
        bt_serialize<std::remove_cv_t<typename T::value_type>>{}(os, v);
      os << 'e';
    }
  };
  template <is_bt_output_list_container T>
  struct bt_deserialize<T>
  {
    using value_type = typename T::value_type;
    void
    operator()(std::span<const byte_t>& s, T& list, size_t depth = 0)
    {
      if (depth >= bt_max_recursion_depth)
        throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
      // Smallest list is 2 bytes "le", for an empty list.
      if (s.size() < 2)
        throw bt_deserialize_invalid(
            "Deserialization failed: end of string found where list expected");
      if (static_cast<char>(s[0]) != 'l')
        throw bt_deserialize_invalid_type(
            "Deserialization failed: expected 'l', found '"s + static_cast<char>(s[0]) + "'"s);
      s = s.subspan(1);
      list.clear();
      while (!s.empty() && static_cast<char>(s[0]) != 'e')
      {
        value_type v;
        bt_deserialize_value(s, v, depth + 1);
        list.insert(list.end(), std::move(v));
      }
      if (s.empty())
        throw bt_deserialize_invalid(
            "Deserialization failed: encountered end of string before list was "
            "finished");
      s = s.subspan(1);  // Consume the 'e'
    }
  };

  /// Serializes a tuple or pair of serializable values (as a list on the wire)

  /// Common implementation for both tuple and pair:
  template <template <typename...> typename Tuple, typename... T>
  struct bt_serialize_tuple
  {
   private:
    template <size_t... Is>
    void
    operator()(std::ostream& os, const Tuple<T...>& elems, std::index_sequence<Is...>)
    {
      os << 'l';
      (bt_serialize<T>{}(os, std::get<Is>(elems)), ...);
      os << 'e';
    }

   public:
    void
    operator()(std::ostream& os, const Tuple<T...>& elems)
    {
      operator()(os, elems, std::index_sequence_for<T...>{});
    }
  };
  template <template <typename...> typename Tuple, typename... T>
  struct bt_deserialize_tuple
  {
   private:
    template <size_t... Is>
    void
    operator()(
        std::span<const byte_t>& s, Tuple<T...>& elems, std::index_sequence<Is...>, size_t depth)
    {
      if (depth >= bt_max_recursion_depth)
        throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
      // Smallest list is 2 bytes "le", for an empty list.
      if (s.size() < 2)
        throw bt_deserialize_invalid(
            "Deserialization failed: end of string found where tuple expected");
      if (static_cast<char>(s[0]) != 'l')
        throw bt_deserialize_invalid_type(
            "Deserialization of tuple failed: expected 'l', found '"s + static_cast<char>(s[0])
            + "'"s);
      s = s.subspan(1);
      (bt_deserialize_value(s, std::get<Is>(elems), depth + 1), ...);
      if (s.empty())
        throw bt_deserialize_invalid(
            "Deserialization failed: encountered end of string before tuple was "
            "finished");
      if (static_cast<char>(s[0]) != 'e')
        throw bt_deserialize_invalid(
            "Deserialization failed: expected end of tuple but found something else");
      s = s.subspan(1);  // Consume the 'e'
    }

   public:
    void
    operator()(std::span<const byte_t>& s, Tuple<T...>& elems, size_t depth = 0)
    {
      operator()(s, elems, std::index_sequence_for<T...>{}, depth);
    }
  };
  template <typename... T>
  struct bt_serialize<std::tuple<T...>> : bt_serialize_tuple<std::tuple, T...>
  {};
  template <typename... T>
  struct bt_deserialize<std::tuple<T...>> : bt_deserialize_tuple<std::tuple, T...>
  {};
  template <typename S, typename T>
  struct bt_serialize<std::pair<S, T>> : bt_serialize_tuple<std::pair, S, T>
  {};
  template <typename S, typename T>
  struct bt_deserialize<std::pair<S, T>> : bt_deserialize_tuple<std::pair, S, T>
  {};

  template <typename T>
  inline constexpr bool is_bt_tuple_v = false;
  template <typename... T>
  inline constexpr bool is_bt_tuple_v<std::tuple<T...>> = true;
  template <typename S, typename T>
  inline constexpr bool is_bt_tuple_v<std::pair<S, T>> = true;

  template <typename T>
  concept is_bt_tuple = is_bt_tuple_v<T>;

  template <typename T>
  concept is_bt_deserializable =
      std::same_as<T, std::string> || std::integral<T> || is_const_byte_span<T>
      || is_bt_output_dict_container<T> || is_bt_output_list_container<T> || is_bt_tuple<T>;

  // General template and base case; this base will only actually be invoked when Ts... is empty,
  // which means we reached the end without finding any variant type capable of holding the value.
  template <typename Variant, typename... Ts>
  struct bt_deserialize_try_variant_impl
  {
    void
    operator()(std::span<const byte_t>&, Variant&, size_t = 0)
    {
      throw bt_deserialize_invalid(
          "Deserialization failed: could not deserialize value into any variant type");
    }
  };

  template <typename... Ts, typename Variant>
  void
  bt_deserialize_try_variant(std::span<const byte_t>& s, Variant& variant, size_t depth = 0)
  {
    if (s.empty())
      throw bt_deserialize_invalid{"Deserialization failed: empty input for variant"};
    bt_deserialize_try_variant_impl<Variant, Ts...>{}(s, variant, depth);
  }

  template <typename Variant, is_bt_deserializable T, typename... Ts>
  struct bt_deserialize_try_variant_impl<Variant, T, Ts...>
  {
    void
    operator()(std::span<const byte_t>& s, Variant& variant, size_t depth = 0)
    {
      if (s.empty())
        throw bt_deserialize_invalid{"Deserialization failed: empty input for variant"};
      const auto first = static_cast<char>(s[0]);
      if (is_bt_output_list_container<T>                              ? first == 'l'
              : is_bt_tuple<T>                                        ? first == 'l'
              : is_bt_output_dict_container<T>                        ? first == 'd'
              : std::integral<T>                                      ? first == 'i'
              : std::same_as<T, std::string> || is_const_byte_span<T> ? first >= '0' && first <= '9'
                                                                      : false)
      {
        T val;
        bt_deserialize_value(s, val, depth);
        variant = std::move(val);
      }
      else
      {
        bt_deserialize_try_variant<Ts...>(s, variant, depth);
      }
    }
  };

  template <typename Variant, typename T, typename... Ts>
    requires(!is_bt_deserializable<T>)
  struct bt_deserialize_try_variant_impl<Variant, T, Ts...>
  {
    void
    operator()(std::span<const byte_t>& s, Variant& variant, size_t depth = 0)
    {
      // Unsupported deserialization type, skip it
      bt_deserialize_try_variant<Ts...>(s, variant, depth);
    }
  };

  // Serialization of a variant; all variant types must be bt-serializable.
  template <typename... Ts>
  struct bt_serialize<std::variant<Ts...>>
  {
    void
    operator()(std::ostream& os, const std::variant<Ts...>& val)
    {
      var::visit(
          [&os](const auto& val) {
            using T = std::remove_cvref_t<decltype(val)>;
            bt_serialize<T>{}(os, val);
          },
          val);
    }
  };

  // Deserialization to a variant; at least one variant type must be bt-deserializble.
  template <typename... Ts>
    requires(is_bt_deserializable<Ts> || ...)
  struct bt_deserialize<std::variant<Ts...>>
  {
    void
    operator()(std::span<const byte_t>& s, std::variant<Ts...>& val, size_t depth = 0)
    {
      bt_deserialize_try_variant<Ts...>(s, val, depth);
    }
  };

  template <>
  struct bt_serialize<bt_value> : bt_serialize<bt_variant>
  {};

  template <>
  struct bt_deserialize<bt_value>
  {
    void
    operator()(std::span<const byte_t>& s, bt_value& val, size_t depth = 0);
  };

  template <typename T>
  struct bt_stream_serializer
  {
    const T& val;
    explicit bt_stream_serializer(const T& val) : val{val}
    {}
    operator std::string() const
    {
      std::ostringstream oss;
      oss << *this;
      return oss.str();
    }
  };
  template <typename T>
  std::ostream&
  operator<<(std::ostream& os, const bt_stream_serializer<T>& s)
  {
    bt_serialize<T>{}(os, s.val);
    return os;
  }

  // True if the type is a std::string, std::string_view, or some a basic_string<Char> for some
  // single-byte type Char.
  template <typename T>
  constexpr bool is_string_like = false;
  template <typename Char>
  inline constexpr bool is_string_like<std::basic_string<Char>> = sizeof(Char) == 1;
  template <typename Char>
  inline constexpr bool is_string_like<std::basic_string_view<Char>> = sizeof(Char) == 1;

}  // namespace llarp::detail

namespace llarp
{

  /// Returns a wrapper around a value reference that can serialize the value directly to an output
  /// stream.  This class is intended to be used inline (i.e. without being stored) as in:
  ///
  ///     std::list<int> my_list{{1,2,3}};
  ///     std::cout << bt_serializer(my_list);
  ///
  /// While it is possible to store the returned object and use it, such as:
  ///
  ///     auto encoded = bt_serializer(42);
  ///     std::cout << encoded;
  ///
  /// this approach is not generally recommended: the returned object stores a reference to the
  /// passed-in type, which may not survive.  If doing this note that it is the caller's
  /// responsibility to ensure the serializer is not used past the end of the lifetime of the value
  /// being serialized.
  ///
  /// Also note that serializing directly to an output stream is more efficient as no intermediate
  /// string containing the entire serialization has to be constructed.
  ///
  template <typename T>
  detail::bt_stream_serializer<T>
  bt_serializer(const T& val)
  {
    return detail::bt_stream_serializer<T>{val};
  }

  /// Serializes the given value into a std::string.
  ///
  ///     int number = 42;
  ///     std::string encoded = bt_serialize(number);
  ///     // Equivalent:
  ///     //auto encoded = (std::string) bt_serialize(number);
  ///
  /// This takes any serializable type: integral types, strings, lists of serializable types, and
  /// string->value maps of serializable types.
  template <typename T>
  std::string
  bt_serialize(const T& val)
  {
    return bt_serializer(val);
  }

  /// Deserializes the given string view directly into `val`.  Usage:
  ///
  ///     std::string encoded = "i42e";
  ///     int value;
  ///     bt_deserialize(encoded, value); // Sets value to 42
  ///
  /// Note that this method can set a value even if in fails, in particular when the value was
  /// parsed successfully but the parsed string still has remaining content.
  ///
  template <typename T>
    requires(!std::is_const_v<T>)
  void
  bt_deserialize(std::span<const byte_t> s, T& val)
  {
    detail::bt_deserialize<T>{}(s, val);
    if (!s.empty())
      throw bt_deserialize_invalid{
          "Deserialization failed: did not consume the entire encoded string"
          + std::to_string(s.size())};
  }

  template <typename T, detail::byte_like Char, std::size_t Extent>
    requires(!std::is_const_v<T> && !std::same_as<std::span<Char, Extent>, std::span<const byte_t>>)
  void
  bt_deserialize(std::span<Char, Extent> s, T& val)
  {
    bt_deserialize(to_const_span(s), val);
  }

  /// Deserializes the given byte span into a `T`, which is returned.
  ///
  ///     std::string encoded = "li1ei2ei3ee"; // bt-encoded list of ints: [1,2,3]
  ///     auto mylist = bt_deserialize<std::list<int>>(to_const_span(encoded));
  ///
  template <typename T>
  T
  bt_deserialize(std::span<const byte_t> s)
  {
    T val;
    bt_deserialize(s, val);
    return val;
  }

  template <typename T, detail::byte_like Char, std::size_t Extent>
    requires(!std::same_as<std::span<Char, Extent>, std::span<const byte_t>>)
  T
  bt_deserialize(std::span<Char, Extent> s)
  {
    return bt_deserialize<T>(to_const_span(s));
  }

  /// Deserializes the given value into a generic `bt_value` type (wrapped std::variant) which is
  /// capable of holding all possible BT-encoded values (including recursion).
  ///
  /// Example:
  ///
  ///     std::string encoded = "i42e";
  ///     auto val = bt_get(to_const_span(encoded));
  ///     int v = get_int<int>(val); // fails unless the encoded value was actually an integer that
  ///                                // fits into an `int`
  ///
  bt_value
  bt_get(std::span<const byte_t> s);

  template <detail::byte_like Char, std::size_t Extent>
    requires(!std::same_as<std::span<Char, Extent>, std::span<const byte_t>>)
  bt_value
  bt_get(std::span<Char, Extent> s)
  {
    return bt_get(to_const_span(s));
  }

  /// Helper functions to extract a value of some integral type from a bt_value which contains
  /// either a int64_t or uint64_t.  Does range checking, throwing std::overflow_error if the stored
  /// value is outside the range of the target type.
  ///
  /// Example:
  ///
  ///     std::string encoded = "i123456789e";
  ///     auto val = bt_get(encoded);
  ///     auto v = get_int<uint32_t>(val); // throws if the decoded value doesn't fit in a uint32_t
  template <std::integral IntType>
  IntType
  get_int(const bt_value& v)
  {
    if (auto* value = std::get_if<uint64_t>(&v))
    {
      if constexpr (!std::is_same_v<IntType, uint64_t>)
        if (*value > static_cast<uint64_t>(std::numeric_limits<IntType>::max()))
          throw std::overflow_error(
              "Unable to extract integer value: stored value is too large for the "
              "requested type");
      return static_cast<IntType>(*value);
    }

    int64_t value = var::get<int64_t>(v);  // throws if no int contained
    if constexpr (!std::is_same_v<IntType, int64_t>)
      if (value > static_cast<int64_t>(std::numeric_limits<IntType>::max())
          || value < static_cast<int64_t>(std::numeric_limits<IntType>::min()))
        throw std::overflow_error(
            "Unable to extract integer value: stored value is outside the range of the "
            "requested type");
    return static_cast<IntType>(value);
  }

}  // namespace llarp

namespace llarp::detail
{
  template <typename Tuple, size_t... Is>
  void
  get_tuple_impl(Tuple& t, const bt_list& l, std::index_sequence<Is...>);
}  // namespace llarp::detail

namespace llarp
{

  /// Converts a bt_list into the given template std::tuple or std::pair.  Throws a
  /// std::invalid_argument if the list has the wrong size or wrong element types.  Supports
  /// recursion (i.e. if the tuple itself contains tuples or pairs).  The tuple (or nested tuples)
  /// may only contain integral types, strings, string_views, bt_list, bt_dict, and tuples/pairs of
  /// those.
  template <typename Tuple>
  Tuple
  get_tuple(const bt_list& x)
  {
    Tuple t;
    detail::get_tuple_impl(t, x, std::make_index_sequence<std::tuple_size_v<Tuple>>{});
    return t;
  }
  template <typename Tuple>
  Tuple
  get_tuple(const bt_value& x)
  {
    return get_tuple<Tuple>(var::get<bt_list>(static_cast<const bt_variant&>(x)));
  }

  class bt_dict_consumer;
  class bt_list_consumer;
}  // namespace llarp

namespace llarp::detail
{
  template <typename T, typename It>
  void
  get_tuple_impl_one(T& t, It& it)
  {
    const bt_variant& v = *it++;
    if constexpr (std::is_integral_v<T>)
    {
      t = llarp::get_int<T>(v);
    }
    else if constexpr (is_bt_tuple<T>)
    {
      if (!std::holds_alternative<bt_list>(v))
        throw std::invalid_argument{
            "Unable to convert tuple: cannot create sub-tuple from non-bt_list"};
      t = get_tuple<T>(var::get<bt_list>(v));
    }
    else if constexpr (std::is_same_v<std::string, T> || std::is_same_v<std::string_view, T>)
    {
      // If we request a string/string_view, we might have the other one and need to copy/view
      // it.
      if (std::holds_alternative<std::string_view>(v))
        t = var::get<std::string_view>(v);
      else
        t = var::get<std::string>(v);
    }
    else
    {
      t = var::get<T>(v);
    }
  }
  template <typename Tuple, size_t... Is>
  void
  get_tuple_impl(Tuple& t, const bt_list& l, std::index_sequence<Is...>)
  {
    if (l.size() != sizeof...(Is))
      throw std::invalid_argument{"Unable to convert tuple: bt_list has wrong size"};
    auto it = l.begin();
    (get_tuple_impl_one(std::get<Is>(t), it), ...);
  }

  template <typename T, typename Consumer>
  T
  consume_impl(Consumer& c)
  {
    if constexpr (std::is_integral_v<T>)
      return c.template consume_integer<T>();
    else if constexpr (detail::is_string_like<T>)
    {
      const auto bytes = c.consume_bytespan();
      return T{reinterpret_cast<const typename T::value_type*>(bytes.data()), bytes.size()};
    }
    else if constexpr (detail::is_const_byte_span<T>)
    {
      const auto bytes = c.consume_bytespan();
      return T{reinterpret_cast<const typename T::element_type*>(bytes.data()), bytes.size()};
    }
    else if constexpr (std::is_same_v<T, bt_dict>)
      return c.consume_dict();
    else if constexpr (std::is_same_v<T, bt_list>)
      return c.consume_list();
    else if constexpr (std::is_same_v<T, bt_dict_consumer>)
      return c.consume_dict_consumer();
    else
    {
      static_assert(std::is_same_v<T, bt_list_consumer>, "Unsupported consume type");
      return c.consume_list_consumer();
    }
  }

}  // namespace llarp::detail

namespace llarp
{

  /// Class that allows you to walk through a bt-encoded list in memory without copying or
  /// allocating memory.  It accesses existing memory directly and so the caller must ensure that
  /// the referenced memory stays valid for the lifetime of the bt_list_consumer object.
  class bt_list_consumer
  {
   protected:
    std::span<const byte_t> data;       // Remaining data; this gets prefix-removed as we go
    const byte_t* start = data.data();  // Pointer to the start of the initial data, so that we can
                                        // get the entire data when needed (e.g. for signatures)
    bt_list_consumer() = default;

    struct load_tag
    {};
    bt_list_consumer(std::span<const byte_t> data, load_tag);

    void
    skip_value_impl(size_t depth);

    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_list_data_impl(size_t depth)
    {
      if (depth >= bt_max_recursion_depth)
        throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
      std::span<const Char> orig{reinterpret_cast<const Char*>(data.data()), data.size()};
      if (data.size() < 2 || !is_list())
        throw bt_deserialize_invalid_type{"next bt value is not a list"};
      data = data.subspan(1);  // Descend into the sublist, consume the "l"
      while (!is_finished())
      {
        skip_value_impl(depth + 1);
        if (data.empty())
          throw bt_deserialize_invalid{
              "bt list consumption failed: hit the end of string before the list was "
              "done"};
      }
      data = data.subspan(1);  // Back out from the sublist, consume the "e"
      return orig.subspan(0, orig.size() - data.size());
    }

    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_dict_data_impl(size_t depth)
    {
      if (depth >= bt_max_recursion_depth)
        throw bt_deserialize_invalid{"bt deserialization exceeded maximum recursion depth"};
      std::span<const Char> orig{reinterpret_cast<const Char*>(data.data()), data.size()};
      if (data.size() < 2 || !is_dict())
        throw bt_deserialize_invalid_type{"next bt value is not a dict"};
      data = data.subspan(1);  // Descent into the dict, consumer the "d"
      while (!is_finished())
      {
        consume_bytespan();  // Key is always a string
        if (!data.empty())
          skip_value_impl(depth + 1);
        if (data.empty())
          throw bt_deserialize_invalid{
              "bt dict consumption failed: hit the end of string before the dict was "
              "done"};
      }
      data = data.subspan(1);  // Back out of the dict, consume the "e"
      return orig.subspan(0, orig.size() - data.size());
    }

   public:
    bt_list_consumer(std::span<const byte_t> data_);
    template <detail::byte_like Char, std::size_t Extent>
      requires(!std::same_as<std::span<Char, Extent>, std::span<const byte_t>>)
    bt_list_consumer(std::span<Char, Extent> data_) : bt_list_consumer{to_const_span(data_)}
    {}

    /// Copy constructor.  Making a copy copies the current position so can be used for multipass
    /// iteration through a list.
    bt_list_consumer(const bt_list_consumer&) = default;
    bt_list_consumer&
    operator=(const bt_list_consumer&) = default;

    /// Returns true if the next value indicates the end of the list
    bool
    is_finished() const;
    /// Returns true if the next element looks like an encoded string
    bool
    is_string() const;
    /// Returns true if the next element looks like an encoded integer
    bool
    is_integer() const;
    /// Returns true if the next element looks like an encoded negative integer
    bool
    is_negative_integer() const;
    /// Returns true if the next element looks like an encoded non-negative integer
    bool
    is_unsigned_integer() const;
    /// Returns true if the next element looks like an encoded list
    bool
    is_list() const;
    /// Returns true if the next element looks like an encoded dict
    bool
    is_dict() const;

    /// Consumes a value into the given type (string_view, string, integer, bt_dict_consumer, etc.).
    /// This is a shortcut for calling consume_string, consume_integer, etc. based on the templated
    /// type.
    template <typename T>
    T
    consume()
    {
      return detail::consume_impl<T>(*this);
    }

    /// Attempt to parse the next value as a string (and advance just past it).  Throws if the next
    /// value is not a string.
    template <detail::byte_like Char = char>
    std::basic_string<Char>
    consume_string()
    {
      const auto bytes = consume_bytespan();
      return std::basic_string<Char>{reinterpret_cast<const Char*>(bytes.data()), bytes.size()};
    }

    /// Attempts to parse the next value as a string and return it as a span of bytes.
    std::span<const byte_t>
    consume_bytespan();

    /// Attempts to parse the next value as an integer (and advance just past it).  Throws if the
    /// next value is not an integer.
    template <std::integral IntType>
    IntType
    consume_integer()
    {
      if (!is_integer())
        throw bt_deserialize_invalid_type{"next value is not an integer"};
      auto next = data;
      IntType ret;
      detail::bt_deserialize<IntType>{}(next, ret);
      data = next;
      return ret;
    }

    /// Consumes a list, return it as a list-like type.  Can also be used for tuples/pairs.  This
    /// typically requires dynamic allocation, but only has to parse the data once.  Compare with
    /// consume_list_data() which allows alloc-free traversal, but requires parsing twice (if the
    /// contents are to be used).
    template <typename T = bt_list>
    T
    consume_list()
    {
      T list;
      consume_list(list);
      return list;
    }

    /// Same as above, but takes a pre-existing list-like data type.
    template <typename T>
    void
    consume_list(T& list)
    {
      if (!is_list())
        throw bt_deserialize_invalid_type{"next bt value is not a list"};
      auto n = data;
      detail::bt_deserialize<T>{}(n, list);
      data = n;
    }

    /// Consumes a dict, return it as a dict-like type.  This typically requires dynamic allocation,
    /// but only has to parse the data once.  Compare with consume_dict_data() which allows
    /// alloc-free traversal, but requires parsing twice (if the contents are to be used).
    template <typename T = bt_dict>
    T
    consume_dict()
    {
      T dict;
      consume_dict(dict);
      return dict;
    }

    /// Same as above, but takes a pre-existing dict-like data type.
    template <typename T>
    void
    consume_dict(T& dict)
    {
      if (!is_dict())
        throw bt_deserialize_invalid_type{"next bt value is not a dict"};
      auto n = data;
      detail::bt_deserialize<T>{}(n, dict);
      data = n;
    }

    /// Attempts to parse the next value as a list and returns a const span containing the entire
    /// thing.  This is recursive into both lists and dicts and likely to be quite inefficient for
    /// large, nested structures (unless the values only need to be skipped but aren't separately
    /// needed).  This, however, does not require dynamic memory allocation.
    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_list_data()
    {
      return consume_list_data_impl<Char>(0);
    }

    /// Attempts to parse the next value as a dict and returns a const span containing the entire
    /// thing.  This is recursive into both lists and dicts and likely to be quite inefficient for
    /// large, nested structures (unless the values only need to be skipped but aren't separately
    /// needed).  This, however, does not require dynamic memory allocation.
    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_dict_data()
    {
      return consume_dict_data_impl<Char>(0);
    }

    /// Shortcut for wrapping `consume_list_data()` in a new list consumer
    bt_list_consumer
    consume_list_consumer();
    /// Shortcut for wrapping `consume_dict_data()` in a new dict consumer
    bt_dict_consumer
    consume_dict_consumer();

    /// Consumes a string as a signature value, as added via bt_list_producer::append_signature.
    /// The expected signed message (i.e. the data parsed up to the current point) and the signature
    /// itself (the next element string value) are passed to the given VerifyFunc as two
    /// std::span<const byte_t> arguments.  The first argument is the allegedly signed message
    /// (i.e. already-consumed list data), and the second argument is the signature.
    ///
    /// The VerifyFunc must not return a value (to prevent against accidentally passing a
    /// bool-returning verification function); it should (typically) be a function that throws on
    /// signature verification rather than returning a success value.  Any such exception is not
    /// caught here (and so propagates back to the consume_signature() caller).
    ///
    /// Does not return a value (if the signature is needed then the callback can copy/store it).
    template <typename VerifyFunc>
    void
    consume_signature(VerifyFunc verify)
    {
      using Span = std::span<const byte_t>;
      static_assert(
          std::is_invocable_v<VerifyFunc, Span&&, Span&&>,
          "consume_signature verify function must take two std::span<const byte_t> arguments");
      static_assert(
          std::is_void_v<decltype(verify(Span{}, Span{}))>,
          "consume_signature verify function must not return a value");

      Span message{start, static_cast<size_t>(data.data() - start)};
      verify(std::move(message), consume_bytespan());
    }

    /// Number of bytes consumed from the original input, not including remaining unparsed data.
    size_t
    consumed_bytes() const;

    /// Skips remaining values and consumes the terminating `e`. Extra data after the list is left
    /// unconsumed.
    void
    consume_end();

    /// Consumes a value without returning it.
    void
    skip_value();

    /// Finishes reading the list by reading through (and ignoring) any remaining values until it
    /// reaches the end of the list, and confirms that the end of the list is in fact the end of the
    /// input.  Will throw if anything doesn't parse, or if the list terminates but *isn't* at the
    /// end of the buffer being parsed.
    ///
    /// It is not required to call this, but not calling it will not notice if there is invalid data
    /// later in the list or after the end of the list.
    void
    finish();
  };

  /// Class that allows you to walk through key-value pairs of a bt-encoded dict in memory without
  /// copying or allocating memory.  It accesses existing memory directly and so the caller must
  /// ensure that the referenced memory stays valid for the lifetime of the bt_dict_consumer object.
  class bt_dict_consumer : private bt_list_consumer
  {
    std::string_view key_;

    /// Consume the key if not already consumed and there is a key present (rather than 'e').
    /// Throws exception if what should be a key isn't a string, or if the key consumes the entire
    /// data (i.e. requires that it be followed by something).  Returns true if the key was consumed
    /// (either now or previously and cached).
    bool
    consume_key();

    /// Clears the cached key and returns it.  Must have already called consume_key directly or
    /// indirectly via one of the `is_{...}` methods.
    std::string_view
    flush_key();

   public:
    bt_dict_consumer(std::span<const byte_t> data_);
    template <detail::byte_like Char, std::size_t Extent>
      requires(!std::same_as<std::span<Char, Extent>, std::span<const byte_t>>)
    bt_dict_consumer(std::span<Char, Extent> data_) : bt_dict_consumer{to_const_span(data_)}
    {}

    /// Copy constructor.  Making a copy copies the current position so can be used for multipass
    /// iteration through a list.
    bt_dict_consumer(const bt_dict_consumer&) = default;
    bt_dict_consumer&
    operator=(const bt_dict_consumer&) = default;

    /// Returns true if the next value indicates the end of the dict
    bool
    is_finished();
    /// Operator bool is an alias for `!is_finished()`
    operator bool();
    /// Returns true if the next value looks like an encoded string
    bool
    is_string();
    /// Returns true if the next element looks like an encoded integer
    bool
    is_integer();
    /// Returns true if the next element looks like an encoded negative integer
    bool
    is_negative_integer();
    /// Returns true if the next element looks like an encoded non-negative integer
    bool
    is_unsigned_integer();
    /// Returns true if the next element looks like an encoded list
    bool
    is_list();
    /// Returns true if the next element looks like an encoded dict
    bool
    is_dict();
    /// Returns the key of the next pair.  This does not have to be called; it is also returned by
    /// all of the other consume_* methods.  The value is cached whether called here or by some
    /// other method; accessing it multiple times simple accesses the cache until the next value is
    /// consumed.
    std::string_view
    key();

    /// Attempt to parse the next value as a string->string pair (and advance just past it).  Throws
    /// if the next value is not a string.
    template <detail::byte_like Char = char>
    std::pair<std::string_view, std::basic_string_view<Char>>
    next_string()
    {
      if (!is_string())
        throw bt_deserialize_invalid_type{
            "expected a string, but found "s + static_cast<char>(data.front())};
      std::pair<std::string_view, std::basic_string_view<Char>> ret;
      const auto bytes = bt_list_consumer::consume_bytespan();
      ret.second = {reinterpret_cast<const Char*>(bytes.data()), bytes.size()};
      ret.first = flush_key();
      return ret;
    }

    /// Attempt to parse the next value as a string->string pair without advancing the consumer.
    /// Throws if the next value is not a string.
    std::pair<std::string_view, std::string_view>
    peek_string() const;

    /// Attempt to parse the next value as a string->byte span pair (and advance just past it).
    /// Throws if the next value is not a string.
    std::pair<std::string_view, std::span<const byte_t>>
    next_span();

    /// Attempts to parse the next value as an string->integer pair (and advance just past it).
    /// Throws if the next value is not an integer.
    template <typename IntType>
    std::pair<std::string_view, IntType>
    next_integer()
    {
      if (!is_integer())
        throw bt_deserialize_invalid_type{"next bt dict value is not an integer"};
      std::pair<std::string_view, IntType> ret;
      ret.second = bt_list_consumer::consume_integer<IntType>();
      ret.first = flush_key();
      return ret;
    }

    /// Consumes a string->list pair, return it as a list-like type.  This typically requires
    /// dynamic allocation, but only has to parse the data once.  Compare with consume_list_data()
    /// which allows alloc-free traversal, but requires parsing twice (if the contents are to be
    /// used).
    template <typename T = bt_list>
    std::pair<std::string_view, T>
    next_list()
    {
      std::pair<std::string_view, T> pair;
      pair.first = next_list(pair.second);
      return pair;
    }

    /// Same as above, but takes a pre-existing list-like data type.  Returns the key.
    template <typename T>
    std::string_view
    next_list(T& list)
    {
      if (!is_list())
        throw bt_deserialize_invalid_type{"next bt value is not a list"};
      bt_list_consumer::consume_list(list);
      return flush_key();
    }

    /// Consumes a string->dict pair, return it as a dict-like type.  This typically requires
    /// dynamic allocation, but only has to parse the data once.  Compare with consume_dict_data()
    /// which allows alloc-free traversal, but requires parsing twice (if the contents are to be
    /// used).
    template <typename T = bt_dict>
    std::pair<std::string_view, T>
    next_dict()
    {
      std::pair<std::string_view, T> pair;
      pair.first = next_dict(pair.second);
      return pair;
    }

    /// Same as above, but takes a pre-existing dict-like data type.  Returns the key.
    template <typename T>
    std::string_view
    next_dict(T& dict)
    {
      if (!is_dict())
        throw bt_deserialize_invalid_type{"next bt value is not a dict"};
      bt_list_consumer::consume_dict(dict);
      return flush_key();
    }

    /// Attempts to parse the next value as a string->list pair and returns a const span containing
    /// the entire thing.  This is recursive into both lists and dicts and likely to be quite
    /// inefficient for large, nested structures (unless the values only need to be skipped but
    /// aren't separately needed).  This, however, does not require dynamic memory allocation.
    template <detail::byte_like Char = byte_t>
    std::pair<std::string_view, std::span<const Char>>
    next_list_data()
    {
      if (data.size() < 2 || !is_list())
        throw bt_deserialize_invalid_type{"next bt dict value is not a list"};
      return {flush_key(), bt_list_consumer::consume_list_data<Char>()};
    }

    /// Same as next_list_data(), but wraps the value in a bt_list_consumer for convenience
    std::pair<std::string_view, bt_list_consumer>
    next_list_consumer();

    /// Attempts to parse the next value as a string->dict pair and returns a const span containing
    /// the entire thing.  This is recursive into both lists and dicts and likely to be quite
    /// inefficient for large, nested structures (unless the values only need to be skipped but
    /// aren't separately needed).  This, however, does not require dynamic memory allocation.
    template <detail::byte_like Char = byte_t>
    std::pair<std::string_view, std::span<const Char>>
    next_dict_data()
    {
      if (data.size() < 2 || !is_dict())
        throw bt_deserialize_invalid_type{"next bt dict value is not a dict"};
      return {flush_key(), bt_list_consumer::consume_dict_data<Char>()};
    }

    /// Same as next_dict_data(), but wraps the value in a bt_dict_consumer for convenience
    std::pair<std::string_view, bt_dict_consumer>
    next_dict_consumer();

    /// Parses the next value as a string->string pair that has been constructed to contain a
    /// signature produced via bt_dict_producer::append_signature.  Returns a tuple of three
    /// values:
    ///
    /// - the key (std::string_view)
    /// - the message that is allegedly signed, consisting of all (so-far) consumed data from the
    /// dict (std::span<const byte_t>)
    /// - the signature value (std::span<const byte_t>)
    ///
    /// Verification of the signature is up to the caller.  See also consume_signature().
    std::tuple<std::string_view, std::span<const byte_t>, std::span<const byte_t>>
    next_signature()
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

    /// Skips ahead until we find the first key >= the given key or reach the end of the dict.
    /// Returns true if we found an exact match, false if we reached some greater value or the end.
    /// If we didn't hit the end, the next `consumer_*()` call will return the key-value pair we
    /// found (either the exact match or the first key greater than the requested key).
    ///
    /// Two important notes:
    ///
    /// - properly encoded bt dicts must have lexicographically sorted keys, and this method assumes
    ///   that the input is correctly sorted (and thus if we find a greater value then your key does
    ///   not exist).
    /// - this is irreversible; you cannot returned to skipped values without reparsing.  (You *can*
    ///   however, make a copy of the bt_dict_consumer before calling and use the copy to return to
    ///   the pre-skipped position).
    bool
    skip_until(std::string_view find);

    /// This functions nearly identically to skip_until; it will return if we found an exact match
    /// but will throw if the key is not found. If we didn't throw, the next `consumer_*()` call
    /// will return the key-value pair we found.
    ///
    /// Two important notes:
    ///
    /// - properly encoded bt dicts must have lexicographically sorted keys, and this method assumes
    ///   that the input is correctly sorted (and thus if we find a greater value then your key does
    ///   not exist).
    /// - this is irreversible; you cannot returned to skipped values without reparsing.  (You *can*
    ///   however, make a copy of the bt_dict_consumer before calling and use the copy to return to
    ///   the pre-skipped position).
    void
    required(std::string_view find);

    /// The `consume_*` functions are wrappers around next_whatever that discard the returned key.
    ///
    /// Intended for use with skip_until such as:
    ///
    ///     std::string value;
    ///     if (d.skip_until("key"))
    ///         value = d.consume_string();
    ///

    std::span<const byte_t>
    consume_bytespan();
    template <detail::byte_like Char = char>
    auto
    consume_string()
    {
      const auto bytes = consume_bytespan();
      return std::basic_string<Char>{reinterpret_cast<const Char*>(bytes.data()), bytes.size()};
    }

    template <typename IntType>
    auto
    consume_integer()
    {
      return next_integer<IntType>().second;
    }

    template <typename T = bt_list>
    auto
    consume_list()
    {
      return next_list<T>().second;
    }

    template <typename T>
    void
    consume_list(T& list)
    {
      next_list(list);
    }

    template <typename T = bt_dict>
    auto
    consume_dict()
    {
      return next_dict<T>().second;
    }

    template <typename T>
    void
    consume_dict(T& dict)
    {
      next_dict(dict);
    }

    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_list_data()
    {
      return next_list_data<Char>().second;
    }
    template <detail::byte_like Char = byte_t>
    std::span<const Char>
    consume_dict_data()
    {
      return next_dict_data<Char>().second;
    }

    /// Shortcut for wrapping `consume_list_data()` in a new list consumer
    bt_list_consumer
    consume_list_consumer();
    /// Shortcut for wrapping `consume_dict_data()` in a new dict consumer
    bt_dict_consumer
    consume_dict_consumer();

    /// Consumes and verifies a signature.  This method, unlike the above consume_ functions, is a
    /// little different from its `next_signature` counterpart: it returns nothing, but takes a
    /// verification function to call with the expected message data and signature as two
    /// std::span<const byte_t> arguments:
    ///
    ///     void verifier(std::span<const byte_t> msg, std::span<const byte_t> sig);
    ///
    /// The first parameter is the allegedly signed message (i.e. already-consumed dict data), and
    /// the second argument is the signature.
    ///
    /// The VerifyFunc return value must be void; non-void returning functions are explicitly
    /// disallowed to prevent accidentally passing a bool-return verification function.  The verify
    /// function may throw if desired (the exception is not caught and will propagate back to the
    /// consume_signature() caller).
    ///
    /// Does not return a value (if the signature needs to be stored then the callback can
    /// copy/store it).
    template <typename VerifyFunc>
    void
    consume_signature(VerifyFunc verify)
    {
      using Span = std::span<const byte_t>;
      static_assert(
          std::is_invocable_v<VerifyFunc, Span, Span>,
          "consume_signature verify function must take two std::span<const byte_t> arguments");
      auto [key, msg, sig] = next_signature();
      static_assert(
          std::is_void_v<decltype(verify(msg, sig))>,
          "consume_signature verify function must not return a value");
      verify(msg, sig);
    }

    /// Consumes a value into the given type (string_view, string, integer, bt_dict_consumer, etc.).
    /// This is a shortcut for calling consume_string, consume_integer, etc. based on the templated
    /// type.
    template <typename T>
    T
    consume()
    {
      return detail::consume_impl<T>(*this);
    }

    /// Advances to and requires the given key (as if by calling `required()`) and then throws if
    /// the key was not found; otherwise returns the value parsed into the given type.
    template <typename T>
    T
    require(std::string_view key)
    {
      required(key);
      return consume<T>();
    }

    /// Advances to and requires the given key (as if by calling `required()`) and then throws if
    /// the key was not found; otherwise calls consume_signature() with the given verification
    /// function to verify the signature value against the prior dict data.
    template <typename VerifyFunc>
    void
    require_signature(std::string_view key, VerifyFunc&& verify)
    {
      required(key);
      return consume_signature(std::forward<VerifyFunc>(verify));
    }

    /// Advances to a given key (as if by calling `skip_until`) and then returns std::nullopt if the
    /// key was not found; otherwise returns the value parsed into the given type.  Note that this
    /// will still throw if the key exists but has an incompatible value (e.g. calling
    /// `d.maybe<int>("x")` when the value at "x" is a string).
    template <typename T>
    std::optional<T>
    maybe(std::string_view key)
    {
      if (!skip_until(key))
        return std::nullopt;
      return consume<T>();
    }

    /// Number of bytes consumed from the original input, not including remaining unparsed data.
    size_t
    consumed_bytes() const;

    /// Skips remaining keys and consumes the terminating `e`. Extra data after the dict is left
    /// unconsumed.
    void
    consume_end();

    /// Finishes reading the dict by reading through (and ignoring) any remaining keys until it
    /// reaches the end of the dict, and confirms that the end of the dict is in fact the end of the
    /// input.  Will throw if anything doesn't parse, or if the dict terminates but *isn't* at the
    /// end of the buffer being parsed.
    ///
    /// It is not required to call this, but not calling it will not notice if there is invalid data
    /// later in the dict or after the end of the dict.
    void
    finish();
  };
}  // namespace llarp

namespace llarp::detail
{
  std::pair<some64, bool>
  bt_deserialize_integer(std::span<const byte_t>& s);

  template struct bt_deserialize<int64_t>;
  template struct bt_deserialize<uint64_t>;
}  // namespace llarp::detail
