#pragma once

// HTTP/1.1 request heads and chunked bodies (RFC 9112), parsed strictly
// where lenient parsing enables request smuggling: Content-Length with
// Transfer-Encoding, differing Content-Lengths, obs-fold, whitespace before
// the colon and bare CR are all rejected; HTTP/1.1 needs exactly one Host.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "http.h"

namespace ca {

struct H1Limits {
  size_t max_head = 64 * 1024;
  size_t max_target = 8192;
  size_t max_fields = 100;
};

struct H1Head {
  std::string method;
  std::string target;     // origin-form (absolute-form is reduced to it)
  std::string authority;  // Host, or the absolute-form authority
  int minor = 1;          // HTTP/1.<minor>
  Headers headers;
  // Body framing (RFC 9112 section 6.3).
  bool chunked = false;
  std::optional<uint64_t> content_length;
  bool keep_alive = true;
  bool expect_continue = false;
};

struct H1ParseResult {
  enum class Status : uint8_t { Incomplete, Done, Error };
  Status status = Status::Incomplete;
  size_t consumed = 0;  // bytes of the head, when Done
  int error = 0;        // HTTP status to answer with, when Error
  H1Head head;
};

H1ParseResult parse_request_head(std::string_view in, const H1Limits& limits = {});

// An upstream's response head. Framing follows RFC 9112 section 6.3, except
// that Transfer-Encoding with Content-Length, conflicting lengths and other
// ambiguities are errors (the proxy answers 502) rather than resolved.
struct H1ResponseHead {
  enum class Body : uint8_t { None, Length, Chunked, Close };
  int status = 0;
  int minor = 1;
  Headers headers;
  Body body = Body::None;
  std::optional<uint64_t> content_length;
  bool keep_alive = true;  // the connection may be reused after the body
};

struct H1ResponseResult {
  enum class Status : uint8_t { Incomplete, Done, Error };
  Status status = Status::Incomplete;
  size_t consumed = 0;
  H1ResponseHead head;
};

// `head_request`: the request was HEAD, so no body follows.
H1ResponseResult parse_response_head(std::string_view in, bool head_request,
                                     const H1Limits& limits = {64 * 1024, 0, 256});

// A token (RFC 9110 section 5.6.2), as field names must be.
bool is_field_name(std::string_view s);
// The lower-cased options of every Connection field.
std::vector<std::string> connection_options(const Headers& headers);

// Incremental chunked decoder (RFC 9112 section 7.1). Trailer fields are
// read and discarded.
class ChunkedDecoder {
 public:
  enum class Status : uint8_t { More, Done, Error };
  // Decodes from `in`, appending at most `max_out` body bytes to `out`.
  // `consumed` is how much of `in` was used.
  Status decode(std::string_view in, std::string& out, size_t max_out, size_t& consumed);
  bool done() const noexcept { return state_ == State::Done; }

 private:
  enum class State : uint8_t { Size, Ext, SizeLf, Data, DataCr, DataLf, Trailer, TrailerLf, Done };
  State state_ = State::Size;
  uint64_t remaining_ = 0;
  unsigned digits_ = 0;
  size_t line_ = 0;      // bytes in the current extension or trailer line
  size_t trailers_ = 0;  // total trailer bytes
  bool empty_line_ = true;
};

}  // namespace ca
