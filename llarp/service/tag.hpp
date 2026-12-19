#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/util/aligned.hpp>
#include <sodium/crypto_generichash.h>

#include <algorithm>
#include <string_view>

namespace llarp::service
{
  struct Tag
  {
   public:
    static constexpr size_t SIZE = 16;
    constexpr size_t
    size() const noexcept
    {
      return SIZE;
    }
    using Data = std::array<byte_t, SIZE>;
    constexpr byte_t*
    data() noexcept
    {
      return m_data.data();
    }
    constexpr const byte_t*
    data() const noexcept
    {
      return m_data.data();
    }
    constexpr const std::array<byte_t, SIZE>&
    as_array() const noexcept
    {
      return m_data;
    }
    using iter_t = Data::iterator;
    using c_iter_t = Data::const_iterator;
    constexpr iter_t
    begin() noexcept
    {
      return m_data.begin();
    }
    constexpr iter_t
    end() noexcept
    {
      return m_data.end();
    }
    constexpr c_iter_t
    begin() const noexcept
    {
      return m_data.begin();
    }
    constexpr c_iter_t
    end() const noexcept
    {
      return m_data.end();
    }
    std::string_view
    ToView() const noexcept
    {
      return std::string_view{
          reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
    }
    void
    Fill(byte_t ch) noexcept
    {
      m_data.fill(ch);
    }

   private:
    Data m_data{};

   public:
    constexpr bool
    operator==(const Tag& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const Tag& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const Tag& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    Tag&
    operator=(const byte_t* ptr) noexcept
    {
      return AssignPtr{*this} = ptr;
    }
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr Tag
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      Tag ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    Tag() = default;
    explicit Tag(const byte_t* buf)
    {
      *this = buf;
    }
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit Tag(const Kind_t& data)
    {
      static_assert(llarp::aligned_buffer_size_v<Kind_t> == SIZE);
      std::ranges::copy(data, m_data.begin());
    }

   public:
    inline std::string
    ToHex() const noexcept
    {
      return oxenc::to_hex(begin(), end());
    }
    inline bool
    BEncode(std::span<byte_t>& buf) const
    {
      return bencode_write_bytestring(buf, data(), size());
    }
    inline bool
    BDecode(std::span<const byte_t>& buf)
    {
      std::span<const byte_t> str{};
      if (not bencode_read_string(buf, str))
        return false;
      if (str.size() != size())
        return false;
      std::ranges::copy(str, begin());
      return true;
    }
    inline void
    Zero()
    {
      llarp::Zero(data(), size());
    }
    inline bool
    IsZero() const
    {
      return ::sodium_is_zero(data(), size());
    }

   public:
    Tag(const std::string& str) : Tag{}
    {
      // evidently, does nothing on LP64 systems (where size_t is *already*
      // unsigned long but zero-extends this on LLP64 systems
      // 2Jan19: reeee someone undid the patch
      std::ranges::copy(
          std::string_view{str}.substr(0, std::min(std::string::size_type(16), str.size())),
          begin());
    }

    Tag&
    operator=(const std::string& str)
    {
      std::ranges::copy(
          std::string_view{str}.substr(0, std::min(std::string::size_type(16), str.size())),
          begin());
      return *this;
    }

    std::string
    ToString() const;

    bool
    Empty() const
    {
      return data()[0] == 0;
    }
  };
}  // namespace llarp::service

namespace std
{
  template <>
  struct hash<llarp::service::Tag>
  {
    hash<llarp::AlignedBuffer<llarp::service::Tag::SIZE>> m_hasher;
    size_t
    operator()(const llarp::service::Tag& tag) const noexcept
    {
      return m_hasher(tag.as_array());
    }
  };
}  // namespace std
