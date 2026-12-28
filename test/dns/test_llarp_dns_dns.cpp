#include <catch2/catch.hpp>
#include <llarp/dns/dns.hpp>
#include <llarp/dns/message.hpp>
#include <llarp/dns/name.hpp>
#include <llarp/dns/rr.hpp>
#include <llarp/net/net.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/util/buffer.hpp>

#include <algorithm>

constexpr auto tld = ".loki";

TEST_CASE("Test Has TLD", "[dns]")
{
  llarp::dns::Question question;
  question.qname = "a.loki.";
  CHECK(question.HasTLD(tld));
  question.qname = "a.loki..";
  CHECK(not question.HasTLD(tld));
  question.qname = "bepis.loki.";
  CHECK(question.HasTLD(tld));
  question.qname = "bepis.logi.";
  CHECK(not question.HasTLD(tld));
  question.qname = "a.net.";
  CHECK(not question.HasTLD(tld));
  question.qname = "a.boki.";
  CHECK(not question.HasTLD(tld));
  question.qname = "t.co.";
  CHECK(not question.HasTLD(tld));
};

TEST_CASE("Test Is Localhost.loki", "[dns]")
{
  llarp::dns::Question question;

  question.qname = "localhost.loki.";
  CHECK(question.IsLocalhost());
  question.qname = "foo.localhost.loki.";
  CHECK(question.IsLocalhost());
  question.qname = "foo.bar.localhost.loki.";
  CHECK(question.IsLocalhost());

  question.qname = "something.loki.";
  CHECK(not question.IsLocalhost());
  question.qname = "localhost.something.loki.";
  CHECK(not question.IsLocalhost());
  question.qname = "notlocalhost.loki.";
  CHECK(not question.IsLocalhost());
};

TEST_CASE("Test Get Subdomains" , "[dns]")
{
  llarp::dns::Question question;
  std::string expected;

  question.qname = "localhost.loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "foo.localhost.loki.";
  expected = "foo";
  CHECK(question.Subdomains() == expected);

  question.qname = "foo.bar.localhost.loki.";
  expected = "foo.bar";
  CHECK(question.Subdomains() == expected);

  // not legal, but test it anyway
  question.qname = ".localhost.loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = ".loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "loki.";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = ".";
  expected = "";
  CHECK(question.Subdomains() == expected);

  question.qname = "";
  expected = "";
  CHECK(question.Subdomains() == expected);
};

TEST_CASE("Test PTR records", "[dns]")
{
  llarp::huint128_t expected =
      llarp::net::ToHost(llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(10, 10, 10, 1)));
  auto ip = llarp::dns::DecodePTR("1.10.10.10.in-addr.arpa.");
  CHECK(ip);
  CHECK(*ip == expected);

  expected.h.upper = 0x0123456789abcdefUL;
  expected.h.lower = 0xeeee888812341234UL;
  ip = llarp::dns::DecodePTR("4.3.2.1.4.3.2.1.8.8.8.8.e.e.e.e.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa.");
  CHECK(ip);
  CHECK(
      llarp::to_hex(std::span<const byte_t>{reinterpret_cast<const byte_t*>(&expected.h), 16})
      == llarp::to_hex(std::span<const byte_t>{reinterpret_cast<const byte_t*>(&ip->h), 16}));
  CHECK(*ip == expected);
}

TEST_CASE("Test Serialize Header", "[dns]")
{
  std::array<byte_t, 1500> data{};
  auto storage = std::span<byte_t>(data);
  auto buf = storage;
  llarp::dns::MessageHeader hdr, other;
  hdr.id       = 0x1234;
  hdr.fields   = (1 << 15);
  hdr.qd_count = 1;
  hdr.an_count = 1;
  hdr.ns_count = 0;
  hdr.ar_count = 0;
  
  CHECK(hdr.Encode(buf));
  CHECK(llarp::span_consumed(storage, buf).size() == llarp::dns::MessageHeader::Size);

  // rewind
  buf = storage;

  CHECK(other.Decode(buf));
  CHECK(hdr == other);
  CHECK(other.id == 0x1234);
  CHECK(other.fields == (1 << 15));
}

TEST_CASE("Test Serialize Name" , "[dns]")
{
  const std::string name     = "whatever.tld";
  const std::string expected = "whatever.tld.";
  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);
  
  CHECK(llarp::dns::EncodeNameTo(buf, name));

  buf = std::span<byte_t>{data};
  
  CHECK(buf.data()[0] == 8);
  CHECK(buf.data()[1] == 'w');
  CHECK(buf.data()[2] == 'h');
  CHECK(buf.data()[3] == 'a');
  CHECK(buf.data()[4] == 't');
  CHECK(buf.data()[5] == 'e');
  CHECK(buf.data()[6] == 'v');
  CHECK(buf.data()[7] == 'e');
  CHECK(buf.data()[8] == 'r');
  CHECK(buf.data()[9] == 3);
  CHECK(buf.data()[10] == 't');
  CHECK(buf.data()[11] == 'l');
  CHECK(buf.data()[12] == 'd');
  CHECK(buf.data()[13] == 0);
  auto other = llarp::dns::DecodeName(buf);
  CHECK(other);
  CHECK(expected == *other);
}

TEST_CASE("Test serialize question", "[dns]")
{
  const std::string name          = "whatever.tld";
  const std::string expected_name = name + ".";
  llarp::dns::Question q, other;

  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);
  
  q.qname  = name;
  q.qclass = 1;
  q.qtype  = 1;
  CHECK(q.Encode(buf));

  buf = std::span<byte_t>{data};
  
  CHECK(other.Decode(buf));
  CHECK(other.qname == expected_name);
  CHECK(q.qclass == other.qclass);
  CHECK(q.qtype == other.qtype);
}

TEST_CASE("Test Encode/Decode RData" , "[dns]")
{
  std::array<byte_t, 1500> data{};
  std::span<byte_t> buf(data);

  static constexpr size_t rdatasize = 32;
  llarp::dns::RR_RData_t rdata(rdatasize);
  std::ranges::fill(rdata, 'a');
  llarp::dns::RR_RData_t other_rdata;

  auto storage = buf;
  CHECK(llarp::dns::EncodeRData(buf, rdata));
  CHECK(llarp::span_consumed(storage, buf).size() == rdatasize + sizeof(uint16_t));

  buf = storage;
  
  CHECK(llarp::dns::DecodeRData(buf, other_rdata));
  CHECK(rdata == other_rdata);
}

TEST_CASE("Test reserved names", "[dns]")
{
    using namespace llarp::dns;
    CHECK(NameIsReserved("loki.loki"));
    CHECK(NameIsReserved("loki.loki."));
    CHECK(NameIsReserved("snode.loki"));
    CHECK(NameIsReserved("snode.loki."));
    CHECK(NameIsReserved("foo.loki.loki"));
    CHECK(NameIsReserved("foo.loki.loki."));
    CHECK(NameIsReserved("bar.snode.loki"));
    CHECK(NameIsReserved("bar.snode.loki."));
    CHECK_FALSE(NameIsReserved("barsnode.loki."));
    CHECK_FALSE(NameIsReserved("barsnode.loki"));
    CHECK_FALSE(NameIsReserved("alltheloki.loki"));
    CHECK_FALSE(NameIsReserved("alltheloki.loki."));
}

TEST_CASE("ResourceRecord decode and CNAME TLD matching", "[dns]")
{
  SECTION("Decode reads an uncompressed owner name")
  {
    llarp::dns::ResourceRecord rr{"whatever.tld.", llarp::dns::qTypeA, {1, 2, 3, 4}};
    std::array<byte_t, 1500> data{};
    std::span<byte_t> buf{data};
    REQUIRE(rr.Encode(buf));

    buf = std::span<byte_t>{data};
    llarp::dns::ResourceRecord other;
    REQUIRE(other.Decode(buf));
    CHECK(other.rr_name == "whatever.tld.");
    CHECK(other.rr_type == llarp::dns::qTypeA);
    CHECK(other.rData == rr.rData);
  }

  SECTION("Decode accepts a compression pointer without treating it as a label")
  {
    std::array<byte_t, 16> raw{};
    raw[0] = 0xC0;
    raw[1] = 0x0C;
    raw[2] = 0x00;
    raw[3] = llarp::dns::qTypeCNAME;
    raw[4] = 0x00;
    raw[5] = llarp::dns::qClassIN;
    raw[6] = 0;
    raw[7] = 0;
    raw[8] = 0;
    raw[9] = 1;
    raw[10] = 0;
    raw[11] = 1;
    raw[12] = 0;
    std::span<byte_t> buf{raw};
    llarp::dns::ResourceRecord rr;
    REQUIRE(rr.Decode(buf));
    CHECK(rr.rr_name.empty());
    CHECK(rr.rr_type == llarp::dns::qTypeCNAME);
    CHECK(rr.rData == llarp::dns::RR_RData_t{0});
  }

  SECTION("HasCNameForTLD matches a real .loki CNAME and rejects same-length misses")
  {
    auto encode_name = [](std::string_view name) {
      std::array<byte_t, 256> tmp{};
      std::span<byte_t> buf{tmp};
      REQUIRE(llarp::dns::EncodeNameTo(buf, name));
      auto used = llarp::span_consumed(std::span<byte_t>{tmp}, buf);
      return llarp::dns::RR_RData_t{used.begin(), used.end()};
    };

    llarp::dns::ResourceRecord match{"q.example.", llarp::dns::qTypeCNAME, encode_name("abcd.loki")};
    CHECK(match.HasCNameForTLD(".loki"));

    // DecodeName yields "abcd." (size 5), same length as ".loki". The old check
    // underflowed size - tld.size() - 1 to npos and matched npos == npos.
    llarp::dns::ResourceRecord miss{"q.example.", llarp::dns::qTypeCNAME, encode_name("abcd")};
    CHECK_FALSE(miss.HasCNameForTLD(".loki"));

    llarp::dns::ResourceRecord other{"q.example.", llarp::dns::qTypeCNAME, encode_name("abcde")};
    CHECK_FALSE(other.HasCNameForTLD(".snode"));
  }
}

TEST_CASE("DNS bounds and malformed input safety", "[dns]")
{
  SECTION("DecodeName handles root-only name with trimTrailingDot")
  {
    std::array<byte_t, 1> raw{0x00};
    std::span<byte_t> buf{raw};
    auto res = llarp::dns::DecodeName(buf, true);
    REQUIRE(res.has_value());
    CHECK(res->empty());
  }

  SECTION("DecodeName rejects truncated name without null terminator")
  {
    std::array<byte_t, 4> raw{0x03, 'a', 'b', 'c'};
    std::span<byte_t> buf{raw};
    auto res = llarp::dns::DecodeName(buf, true);
    CHECK_FALSE(res.has_value());
  }

  SECTION("EncodeNameTo checks buffer bounds before writing length and terminator")
  {
    std::array<byte_t, 4> exact_no_term{};
    std::span<byte_t> buf{exact_no_term};
    // "abc" needs 1 (len) + 3 ("abc") + 1 (root 0) = 5 bytes; 4 bytes must fail safely.
    CHECK_FALSE(llarp::dns::EncodeNameTo(buf, "abc"));

    std::span<byte_t> empty_buf{};
    CHECK_FALSE(llarp::dns::EncodeNameTo(empty_buf, "abc"));
  }

  SECTION("AddTXTReply rejects oversized text without OOB write")
  {
    llarp::dns::Question q{};
    q.qname = "txt.loki.";
    q.qtype = llarp::dns::qTypeTXT;
    q.qclass = llarp::dns::qClassIN;
    llarp::dns::Message msg{q};
    CHECK_THROWS_AS(msg.AddTXTReply(std::string(2048, 'x')), std::length_error);

    // 300-byte TXT should split into 255 + 45 chunks cleanly
    llarp::dns::Message msg2{q};
    REQUIRE_NOTHROW(msg2.AddTXTReply(std::string(300, 'a')));
    REQUIRE(msg2.answers.size() == 1);
    REQUIRE(msg2.answers[0].rData.size() == 1 + 255 + 1 + 45);
    CHECK(msg2.answers[0].rData[0] == 255);
    CHECK(msg2.answers[0].rData[256] == 45);
  }

  SECTION("MaybeParseDNSMessage rejects forged huge counts without giant allocation")
  {
    std::array<byte_t, llarp::dns::MessageHeader::Size> raw{};
    auto buf = std::span<byte_t>{raw};
    llarp::dns::MessageHeader hdr{};
    hdr.id = 0x4242;
    hdr.fields = 0;
    hdr.qd_count = 65535;
    hdr.an_count = 65535;
    hdr.ns_count = 65535;
    hdr.ar_count = 65535;
    REQUIRE(hdr.Encode(buf));

    auto parsed = llarp::dns::MaybeParseDNSMessage(std::span<byte_t>{raw});
    CHECK_FALSE(parsed.has_value());
  }
}
