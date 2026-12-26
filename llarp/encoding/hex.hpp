#pragma once
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>

#include <llarp/encoding/byte_type.hpp>

namespace llarp::detail
{

  /// Compile-time generated lookup tables hex conversion
  struct hex_table
  {
    std::array<char, 256> from_hex_lut{};
    std::array<char, 16> to_hex_lut{};
    constexpr hex_table() noexcept
    {
      for (size_t c = 0; c < 10; c++)
      {
        from_hex_lut[size_t{'0'} + c] = static_cast<char>(c);
        to_hex_lut[c] = static_cast<char>('0' + c);
      }
      for (size_t c = 0; c < 6; c++)
      {
        from_hex_lut[size_t{'a'} + c] = static_cast<char>(10 + c);
        from_hex_lut[size_t{'A'} + c] = static_cast<char>(10 + c);
        to_hex_lut[10 + c] = static_cast<char>('a' + c);
      }
    }
    constexpr char
    from_hex(unsigned char c) const noexcept
    {
      return from_hex_lut[c];
    }
    constexpr char
    to_hex(unsigned char b) const noexcept
    {
      return to_hex_lut[b];
    }
  };
  inline constexpr hex_table hex_lut{};

  // This main point of this static assert is to force the compiler to compile-time build the
  // constexpr tables.
  static_assert(
      hex_lut.from_hex('a') == 10 && hex_lut.from_hex('F') == 15 && hex_lut.to_hex(13) == 'd');

}  // namespace llarp::detail

namespace llarp
{

  /// Returns the number of characters required to encode a hex string from the given number of
  /// bytes.
  inline constexpr size_t
  to_hex_size(size_t byte_size)
  {
    return byte_size * 2;
  }
  /// Returns the number of bytes required to decode a hex string of the given size.
  inline constexpr size_t
  from_hex_size(size_t hex_size)
  {
    return hex_size / 2;
  }

  /// Iterable object for on-the-fly hex encoding.  Used internally, but also particularly useful
  /// when converting from one encoding to another.
  template <typename InputIt>
  struct hex_encoder final
  {
   private:
    InputIt _it, _end;
    static_assert(sizeof(decltype(*_it)) == 1, "hex_encoder requires chars/bytes input iterator");
    uint8_t c = 0;
    bool second_half = false;

   public:
    using iterator_category = std::input_iterator_tag;
    using difference_type = std::ptrdiff_t;
    using value_type = char;
    using reference = value_type;
    using pointer = void;
    hex_encoder(InputIt begin, InputIt end) : _it{std::move(begin)}, _end{std::move(end)}
    {}

    hex_encoder
    end()
    {
      return {_end, _end};
    }

    bool
    operator==(const hex_encoder& i)
    {
      return _it == i._it && second_half == i.second_half;
    }
    bool
    operator!=(const hex_encoder& i)
    {
      return !(*this == i);
    }

    hex_encoder&
    operator++()
    {
      second_half = !second_half;
      if (!second_half)
        ++_it;
      return *this;
    }
    hex_encoder
    operator++(int)
    {
      hex_encoder copy{*this};
      ++*this;
      return copy;
    }
    char
    operator*()
    {
      return detail::hex_lut.to_hex(
          second_half ? static_cast<unsigned char>(c & 0x0fu)
                      : static_cast<unsigned char>((c = static_cast<uint8_t>(*_it)) >> 4u));
    }
  };

  /// Creates hex digits from a character sequence given by iterators, writes them starting at
  /// `out`. Returns the final value of out (i.e. the iterator positioned just after the last
  /// written hex character).
  template <typename InputIt, typename OutputIt>
  OutputIt
  to_hex(InputIt begin, InputIt end, OutputIt out)
  {
    static_assert(sizeof(decltype(*begin)) == 1, "to_hex requires chars/bytes");
    auto it = hex_encoder{begin, end};
    return std::copy(it, it.end(), out);
  }

  /// Creates a string of hex digits from a character sequence iterator pair
  template <typename It>
  std::string
  to_hex(It begin, It end)
  {
    std::string hex;
    if constexpr (
        std::is_base_of_v<
            std::random_access_iterator_tag,
            typename std::iterator_traits<It>::iterator_category>)
    {
      using std::distance;
      hex.reserve(to_hex_size(distance(begin, end)));
    }
    to_hex(begin, end, std::back_inserter(hex));
    return hex;
  }

  /// Creates a hex string from a const span of bytes
  std::string
  to_hex(std::span<const byte_t> s);
  template <detail::byte_like CharT, std::size_t Extent>
    requires(!std::same_as<std::span<CharT, Extent>, std::span<const byte_t>>)
  std::string
  to_hex(std::span<CharT, Extent> s)
  {
    return to_hex(s.begin(), s.end());
  }
  template <detail::byte_like CharT>
  std::string
  to_hex(const std::basic_string<CharT>& s)
  {
    return to_hex(s.begin(), s.end());
  }

  /// Returns true if the given value is a valid hex digit.
  template <typename CharT>
  constexpr bool
  is_hex_digit(CharT c)
  {
    static_assert(sizeof(CharT) == 1, "is_hex requires chars/bytes");
    return detail::hex_lut.from_hex(static_cast<unsigned char>(c)) != 0
        || static_cast<unsigned char>(c) == '0';
  }

  /// Returns true if all elements in the range are hex characters *and* the string length is a
  /// multiple of 2, and thus suitable to pass to from_hex().
  template <typename It>
  constexpr bool
  is_hex(It begin, It end)
  {
    static_assert(sizeof(decltype(*begin)) == 1, "is_hex requires chars/bytes");
    constexpr bool ra = std::is_base_of_v<
        std::random_access_iterator_tag,
        typename std::iterator_traits<It>::iterator_category>;
    if constexpr (ra)
    {
      using std::distance;
      if (distance(begin, end) % 2 != 0)
        return false;
    }

    size_t count = 0;
    for (; begin != end; ++begin)
    {
      if constexpr (!ra)
        ++count;
      if (!is_hex_digit(*begin))
        return false;
    }
    if constexpr (!ra)
      return count % 2 == 0;
    return true;
  }

  /// Returns true if all elements in the span are hex characters
  template <detail::byte_like CharT, std::size_t Extent>
  constexpr bool
  is_hex(std::span<CharT, Extent> s)
  {
    return is_hex(s.begin(), s.end());
  }

  /// Convert a hex digit into its numeric (0-15) value
  constexpr char
  from_hex_digit(unsigned char x) noexcept
  {
    return detail::hex_lut.from_hex(x);
  }

  /// Constructs a byte value from a pair of hex digits
  constexpr char
  from_hex_pair(unsigned char a, unsigned char b) noexcept
  {
    return static_cast<char>(
        (static_cast<unsigned int>(static_cast<unsigned char>(from_hex_digit(a))) << 4u)
        | static_cast<unsigned int>(static_cast<unsigned char>(from_hex_digit(b))));
  }

  /// Iterable object for on-the-fly hex decoding.  Used internally but also particularly useful
  /// when converting from one encoding to another.  Undefined behaviour if the given iterator range
  /// is not a valid hex string with even length (i.e. is_hex() should return true).
  template <typename InputIt>
  struct hex_decoder final
  {
   private:
    InputIt _it, _end;
    static_assert(sizeof(decltype(*_it)) == 1, "hex_encoder requires chars/bytes input iterator");
    char byte;

   public:
    using iterator_category = std::input_iterator_tag;
    using difference_type = std::ptrdiff_t;
    using value_type = char;
    using reference = value_type;
    using pointer = void;
    hex_decoder(InputIt begin, InputIt end) : _it{std::move(begin)}, _end{std::move(end)}
    {
      if (_it != _end)
        load_byte();
    }

    hex_decoder
    end()
    {
      return {_end, _end};
    }

    bool
    operator==(const hex_decoder& i)
    {
      return _it == i._it;
    }
    bool
    operator!=(const hex_decoder& i)
    {
      return _it != i._it;
    }

    hex_decoder&
    operator++()
    {
      if (++_it != _end)
        load_byte();
      return *this;
    }
    hex_decoder
    operator++(int)
    {
      hex_decoder copy{*this};
      ++*this;
      return copy;
    }
    char
    operator*() const
    {
      return byte;
    }

   private:
    void
    load_byte()
    {
      auto a = *_it;
      auto b = *++_it;
      byte = from_hex_pair(static_cast<unsigned char>(a), static_cast<unsigned char>(b));
    }
  };

  /// Converts a sequence of hex digits to bytes.  Undefined behaviour if any characters are not in
  /// [0-9a-fA-F] or if the input sequence length is not even: call `is_hex` first if you need to
  /// check.  It is permitted for the input and output ranges to overlap as long as out is no later
  /// than begin.  Returns the final value of out (that is, the iterator positioned just after the
  /// last written character).
  template <typename InputIt, typename OutputIt>
  OutputIt
  from_hex(InputIt begin, InputIt end, OutputIt out)
  {
    assert(is_hex(begin, end));
    auto it = hex_decoder(begin, end);
    const auto hend = it.end();
    while (it != hend)
      *out++ = static_cast<detail::byte_type_t<OutputIt>>(*it++);
    return out;
  }

  /// Converts a sequence of hex digits to a string of bytes and returns it.  Undefined behaviour if
  /// the input sequence is not an even-length sequence of [0-9a-fA-F] characters.
  template <typename It>
  std::string
  from_hex(It begin, It end)
  {
    std::string bytes;
    if constexpr (
        std::is_base_of_v<
            std::random_access_iterator_tag,
            typename std::iterator_traits<It>::iterator_category>)
    {
      using std::distance;
      bytes.reserve(from_hex_size(distance(begin, end)));
    }
    from_hex(begin, end, std::back_inserter(bytes));
    return bytes;
  }

  /// Converts hex digits from a byte span into a std::string of bytes.  Undefined
  /// behaviour if any characters are not in [0-9a-fA-F] or if the input sequence length is not
  /// even.
  std::string
  from_hex(std::span<const byte_t> s);
  template <detail::byte_like CharT, std::size_t Extent>
    requires(!std::same_as<std::span<CharT, Extent>, std::span<const byte_t>>)
  std::string
  from_hex(std::span<CharT, Extent> s)
  {
    return from_hex(s.begin(), s.end());
  }
  template <detail::byte_like CharT>
  std::string
  from_hex(const std::basic_string<CharT>& s)
  {
    return from_hex(s.begin(), s.end());
  }

  inline namespace literals
  {
    inline std::string
    operator""_hex(const char* x, size_t n)
    {
      std::span<const char> in{x, n};
      if (!is_hex(in))
        throw std::invalid_argument{"hex literal is not hex"};
      return from_hex(in);
    }
  }  // namespace literals

}  // namespace llarp
