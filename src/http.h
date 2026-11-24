#pragma once

// HTTP message model shared by every transport and handler: multi-value
// headers (Set-Cookie is never comma-joined), the parsed request target, and
// the HTTP-date and percent-decoding helpers (RFC 9110, RFC 3986).

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ca {

// Field names are kept lower-case (as HTTP/3 requires) and compared
// case-insensitively on lookup. Order and duplicates are preserved.
class Headers {
 public:
  using Field = std::pair<std::string, std::string>;

  void add(std::string_view name, std::string_view value);
  // Replaces every field with this name by one.
  void set(std::string_view name, std::string_view value);
  void remove(std::string_view name);
  // First value, if any.
  std::optional<std::string_view> get(std::string_view name) const;
  // All values, in order.
  std::vector<std::string_view> get_all(std::string_view name) const;
  bool contains(std::string_view name) const { return get(name).has_value(); }

  auto begin() const { return fields_.begin(); }
  auto end() const { return fields_.end(); }
  size_t size() const { return fields_.size(); }
  bool empty() const { return fields_.empty(); }

 private:
  std::vector<Field> fields_;
};

std::string to_lower(std::string_view s);
bool iequals(std::string_view a, std::string_view b) noexcept;

struct Request {
  std::string method;
  std::string target;     // as received: path plus optional query
  std::string path;       // percent-decoded path, starts with '/'
  std::string raw_path;   // path before decoding (for redirects)
  std::string query;      // without '?'
  std::string authority;  // :authority or Host
  std::string scheme = "https";
  std::string protocol;   // "HTTP/3" or "HTTP/1.1", for logs
  Headers headers;
  std::string peer;       // client address, for logs and X-Forwarded-For
  uint16_t peer_port = 0;  // REMOTE_PORT for CGI
};

// Splits and decodes a request target ("/a%20b?x=1"). nullopt for an
// origin-form target that does not start with '/', or a path that decodes
// to NUL or contains invalid percent escapes.
struct Target {
  std::string raw_path;
  std::string path;
  std::string query;
};
std::optional<Target> parse_target(std::string_view target);

// Percent-decoding (RFC 3986 section 2.1). nullopt for a malformed escape
// or an encoded NUL.
std::optional<std::string> percent_decode(std::string_view s);

using SysTime = std::chrono::system_clock::time_point;
// IMF-fixdate, e.g. "Sun, 06 Nov 1994 08:49:37 GMT" (RFC 9110 section 5.6.7).
std::string http_date(SysTime t);
// Accepts IMF-fixdate and the two obsolete formats; nullopt otherwise.
std::optional<SysTime> parse_http_date(std::string_view s);

std::string_view reason_phrase(int status) noexcept;

}  // namespace ca
