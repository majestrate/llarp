#include <llarp/util/alloc.h>
#include <llarp/util/bencode.hpp>
#include <cstdlib>
#include <cinttypes>
#include <cstdio>

namespace llarp::bencode_detail
{
  const log::CategoryLogger_ptr logcat = log::Cat("bencode");
}  // namespace llarp::bencode_detail

bool
bencode_read_integer(std::span<const byte_t>& buffer, uint64_t* result)
{
  if (buffer.empty() || buffer.front() != 'i')
    return false;

  char numbuf[32];

  buffer = buffer.subspan(1);

  size_t len =
      llarp::span_read_until(buffer, 'e', reinterpret_cast<byte_t*>(numbuf), sizeof(numbuf) - 1);
  if (!len)
    return false;

  buffer = buffer.subspan(1);

  numbuf[len] = '\0';
  if (result)
    *result = std::strtoull(numbuf, nullptr, 10);
  return true;
}

bool
bencode_read_string(std::span<const byte_t>& buffer, std::span<const byte_t>& result)
{
  char numbuf[10];

  size_t len =
      llarp::span_read_until(buffer, ':', reinterpret_cast<byte_t*>(numbuf), sizeof(numbuf) - 1);
  if (!len)
    return false;

  numbuf[len] = '\0';
  const int num = atoi(numbuf);
  if (num < 0)
    return false;

  const size_t slen = num;

  if (buffer.empty())
    return false;
  buffer = buffer.subspan(1);

  if (buffer.size() < slen)
    return false;
  result = std::span<const byte_t>{buffer.data(), slen};
  buffer = buffer.subspan(slen);
  return true;
}

bool
bencode_read_string(std::span<const byte_t>& buffer)
{
  std::span<const byte_t> ignored;
  return bencode_read_string(buffer, ignored);
}

bool
bencode_write_bytestring(std::span<byte_t>& buff, const void* data, size_t sz)
{
  if (!llarp::span_writef(buff, "%zu:", sz))
    return false;
  auto* bytes = reinterpret_cast<const char*>(data);
  return llarp::span_write(buff, bytes, bytes + sz);
}

bool
bencode_write_uint64(std::span<byte_t>& buff, uint64_t i)
{
  if (!llarp::span_writef(buff, "i%" PRIu64, i))
    return false;

  static const char letter[1] = {'e'};
  return llarp::span_write(buff, std::begin(letter), std::end(letter));
}

bool
bencode_discard(std::span<const byte_t>& buf)
{
  if (buf.empty())
    return true;
  switch (buf.front())
  {
    case 'l':
      return llarp::bencode_read_list(
          [](std::span<const byte_t>& buffer, bool more) -> bool {
            if (more)
              return bencode_discard(buffer);
            return true;
          },
          buf);
    case 'i':
      return bencode_read_integer(buf, nullptr);
    case 'd':
      return llarp::bencode_read_dict(
          [](std::span<const byte_t>& buffer, const std::span<const byte_t>* key) -> bool {
            if (key)
              return bencode_discard(buffer);
            return true;
          },
          buf);
    case '0':
    case '1':
    case '2':
    case '3':
    case '4':
    case '5':
    case '6':
    case '7':
    case '8':
    case '9':
      return bencode_read_string(buf);
    default:
      return false;
  }
}

bool
bencode_write_uint64_entry(std::span<byte_t>& buff, const void* name, size_t sz, uint64_t i)
{
  if (!bencode_write_bytestring(buff, name, sz))
    return false;

  return bencode_write_uint64(buff, i);
}

bool
bencode_start_list(std::span<byte_t>& buff)
{
  static const char letter[1] = {'l'};
  return llarp::span_write(buff, std::begin(letter), std::end(letter));
}

bool
bencode_start_dict(std::span<byte_t>& buff)
{
  static const char letter[1] = {'d'};
  return llarp::span_write(buff, std::begin(letter), std::end(letter));
}

bool
bencode_end(std::span<byte_t>& buff)
{
  static const char letter[1] = {'e'};
  return llarp::span_write(buff, std::begin(letter), std::end(letter));
}
