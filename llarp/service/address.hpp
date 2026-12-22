#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/router_id.hpp>
#include <llarp/util/aligned.hpp>

#include <functional>
#include <numeric>
#include <string>
#include <string_view>
#include <variant>
#include <set>
#include <optional>

namespace llarp::service
{
  /// HS Address
  struct Address
  {
   public:
    static constexpr size_t SIZE = 32;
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
    operator==(const Address& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const Address& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const Address& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    Address&
    operator=(const byte_t* ptr) noexcept
    {
      return AssignPtr{*this} = ptr;
    }
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr Address
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      Address ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    Address() = default;
    explicit Address(const byte_t* buf)
    {
      *this = buf;
    }
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit Address(const Kind_t& data)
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

   public:
    /// if parsed using FromString this contains the subdomain
    /// this member is not used when comparing it's extra data for dns
    std::string subdomain;

    /// list of whitelisted gtld to permit
    static const std::set<std::string> AllowedTLDs;

    /// return true if we permit using this tld
    /// otherwise return false
    static bool
    PermitTLD(const char* tld);

    std::string
    ToString(const char* tld = ".loki") const;

    bool
    FromString(std::string_view str, const char* tld = ".loki");

    explicit Address(const std::string& str)
    {
      if (not FromString(str))
        throw std::runtime_error("invalid address");
    }

    explicit Address(const Data& buf) : m_data{buf}
    {}

    Address(const Address& other) : m_data{other.as_array()}, subdomain{other.subdomain}
    {}

    auto
    operator<=>(const Address& other) const
    {
      return as_array() <=> other.as_array();
    }

    Address&
    operator=(const Address& other) = default;

    dht::Key_t
    ToKey() const;

    RouterID
    ToRouter() const
    {
      return RouterID(data());
    }
  };

  std::optional<std::variant<Address, RouterID>>
  ParseAddress(std::string_view lokinet_addr);

}  // namespace llarp::service
namespace llarp
{
  template <>
  constexpr inline bool IsToStringFormattable<service::Address> = true;

  template <>
  constexpr inline bool is_aligned_buffer<service::Address> = true;

}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::service::Address>
  {
    size_t
    operator()(const llarp::service::Address& addr) const
    {
      size_t h = 0;
      for (const auto b : addr)
        h ^= b;
      return h;
    }
  };
}  // namespace std
