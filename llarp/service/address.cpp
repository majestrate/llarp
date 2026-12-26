#include <llarp/util/alloc.h>
#include <llarp/service/address.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/encoding/base32z.hpp>
#include <algorithm>

namespace llarp::service
{
  const std::set<std::string> Address::AllowedTLDs = {".loki", ".snode"};

  Address::Address(const byte_t* buf)
  {
    *this = buf;
  }

  Address::Address(const std::string& str)
  {
    if (not FromString(str))
      throw std::runtime_error("invalid address");
  }

  Address::Address(const Data& buf) : m_data{buf}
  {}

  Address::Address(const Address& other) : m_data{other.as_array()}, subdomain{other.subdomain}
  {}

  std::string_view
  Address::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  Address::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  Address&
  Address::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  Address::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  Address::Zero()
  {
    llarp::Zero(data(), size());
  }

  bool
  Address::IsZero() const
  {
    return ::sodium_is_zero(data(), size());
  }

  RouterID
  Address::ToRouter() const
  {
    return RouterID(data());
  }

  bool
  Address::PermitTLD(const char* tld)
  {
    std::string gtld(tld);
    std::ranges::transform(gtld, gtld.begin(), ::tolower);
    return AllowedTLDs.count(gtld) != 0;
  }

  std::string
  Address::ToString(const char* tld) const
  {
    if (!PermitTLD(tld))
      return "";
    std::string str;
    if (subdomain.size())
    {
      str = subdomain;
      str += '.';
    }
    str += llarp::to_base32z(begin(), end());
    str += tld;
    return str;
  }

  bool
  Address::FromString(std::string_view str, const char* tld)
  {
    if (!PermitTLD(tld))
      return false;
    // Find, validate, and remove the .tld
    const auto pos = str.find_last_of('.');
    if (pos == std::string::npos)
      return false;
    if (str.substr(pos) != tld)
      return false;
    str = str.substr(0, pos);

    // copy subdomains if they are there (and strip them off)
    const auto idx = str.find_last_of('.');
    if (idx != std::string::npos)
    {
      subdomain = str.substr(0, idx);
      str.remove_prefix(idx + 1);
    }

    // Ensure we have something valid:
    // - must end in a 1-bit value: 'o' or 'y' (i.e. 10000 or 00000)
    // - must have 51 preceeding base32z chars
    // - thus we get 51*5+1 = 256 bits = 32 bytes of output
    if (str.size() != 52 || !llarp::is_base32z(llarp::to_const_span(str))
        || !(str.back() == 'o' || str.back() == 'y'))
      return false;

    llarp::from_base32z(str.begin(), str.end(), begin());
    return true;
  }

  dht::Key_t
  Address::ToKey() const
  {
    PubKey k;
    CryptoManager::instance()->derive_subkey(k, PubKey(data()), 1);
    return dht::Key_t{k.as_array()};
  }

  std::optional<std::variant<Address, RouterID>>
  ParseAddress(std::string_view lokinet_addr)
  {
    RouterID router{};
    service::Address addr{};
    if (router.FromString(lokinet_addr))
      return router;
    if (addr.FromString(lokinet_addr))
      return addr;
    return std::nullopt;
  }

}  // namespace llarp::service
