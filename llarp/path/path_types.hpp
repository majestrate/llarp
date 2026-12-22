#pragma once

#include <llarp/crypto/constants.hpp>
#include <llarp/util/aligned.hpp>

namespace llarp
{
  struct PathID_t final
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
    operator==(const PathID_t& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const PathID_t& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const PathID_t& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    PathID_t&
    operator=(const byte_t* ptr) noexcept
    {
      return AssignPtr{*this} = ptr;
    }
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr PathID_t
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      PathID_t ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    PathID_t() = default;
    explicit PathID_t(const byte_t* buf)
    {
      *this = buf;
    }
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit PathID_t(const Kind_t& data)
    {
      static_assert(llarp::aligned_buffer_size_v<Kind_t> == SIZE);
      std::ranges::copy(data, m_data.begin());
    }

   public:
    inline std::string
    ToHex() const noexcept
    {
      return llarp::to_hex(begin(), end());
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
  };

  template <>
  constexpr inline bool is_aligned_buffer<PathID_t> = true;
}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::PathID_t>
  {
    hash<llarp::AlignedBuffer<llarp::PathID_t::SIZE>> m_hasher;
    size_t
    operator()(const llarp::PathID_t& id) const noexcept
    {
      return m_hasher(id.as_array());
    }
  };
}  // namespace std
