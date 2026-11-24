#pragma once

// FastCGI 1.0 records (the responder role), as used by php-fpm and
// `php-cgi -b`. One request per connection at a time (request ID 1), with
// FCGI_KEEP_CONN when --fastcgi-pool keeps connections.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "cgi.h"

namespace ca::fcgi {

enum Type : uint8_t {
  kBeginRequest = 1,
  kAbortRequest = 2,
  kEndRequest = 3,
  kParams = 4,
  kStdin = 5,
  kStdout = 6,
  kStderr = 7,
};

inline constexpr size_t kMaxContent = 0xffff;

// One record; `content` must not exceed kMaxContent. Padded to 8 bytes.
void append_record(std::string& out, uint8_t type, uint16_t id, std::string_view content);
// `data` as records of at most kMaxContent bytes (nothing when empty).
void append_stream(std::string& out, uint8_t type, uint16_t id, std::string_view data);
// BEGIN_REQUEST for the responder role.
void append_begin(std::string& out, uint16_t id, bool keep_conn);
// Name-value pairs (1- or 4-byte lengths).
std::string encode_params(const Environment& env);

struct Record {
  uint8_t type = 0;
  uint16_t id = 0;
  std::string_view content;
};
// Parses the record at the start of `in`. 0: incomplete; nullopt: not a
// FastCGI 1 record. Otherwise the bytes it occupies (with padding).
std::optional<size_t> parse_record(std::string_view in, Record& r);

}  // namespace ca::fcgi
