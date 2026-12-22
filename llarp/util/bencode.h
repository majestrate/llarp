#pragma once

#include <llarp/constants/proto.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/common.hpp>

#include <functional>
#include <span>

#include <cstdint>

/**
 * bencode.h
 *
 * helper functions for handling bencoding
 * https://en.wikipedia.org/wiki/Bencode for more information on the format
 *
 * Read and write helpers advance the span to the unconsumed suffix.
 * Read helpers do not modify the underlying bytes. `bencode_read_string`
 * records the decoded string as a view into the caller's buffer.
 */

bool
bencode_read_integer(std::span<const byte_t>& buffer, uint64_t* result);

bool
bencode_read_string(std::span<const byte_t>& buffer, std::span<const byte_t>& result);

bool
bencode_read_string(std::span<const byte_t>& buffer);

bool
bencode_write_bytestring(std::span<byte_t>& buff, const void* data, size_t sz);

bool
bencode_write_uint64(std::span<byte_t>& buff, uint64_t i);

/// Write a dictionary entry with a uint64_t value
bool
bencode_write_uint64_entry(std::span<byte_t>& buff, const void* name, size_t sz, uint64_t i);

bool
bencode_start_list(std::span<byte_t>& buff);

bool
bencode_start_dict(std::span<byte_t>& buff);

bool
bencode_end(std::span<byte_t>& buff);

/// read next member, discard it and advance buffer
bool
bencode_discard(std::span<const byte_t>& buf);
