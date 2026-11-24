#pragma once

// The parts of CGI/1.1 (RFC 3875) shared by the CGI and FastCGI handlers:
// the request meta-variables, and the script's response (a header block,
// then the body) streamed to the client.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "config.h"
#include "exchange.h"
#include "resolver.h"

namespace ca {

using Environment = std::vector<std::pair<std::string, std::string>>;

// Meta-variables for a script run. `content_length` is the request body's
// exact length (bodies of unknown length are read first, so it is always
// known). Request fields become HTTP_* variables, except:
//   - names that are not letters, digits and '-' (an "X_User" field would
//     otherwise collide with "X-User"; Apache and nginx drop them too);
//   - Proxy, which would become HTTP_PROXY, the outbound proxy setting of
//     many HTTP libraries (httpoxy, CVE-2016-5385);
//   - Content-Type and Content-Length (CONTENT_TYPE, CONTENT_LENGTH).
// Repeated fields are joined with ", " ("; " for Cookie).
Environment cgi_environment(const Config& config, const Request& r, const Resolution& res,
                            uint64_t content_length);

// The UTF-8 form of a path (std::filesystem::path::string() uses the ANSI
// code page on Windows).
std::string path_utf8(const std::filesystem::path& p);

// Streams a script's output to the client. The head is parsed strictly
// (RFC 3875 section 6): field names must be tokens, `Status` must be
// 200-599, and `Location` without `Status` is a 302. Lines before the first
// field that are not fields are dropped (php-cgi startup warnings on
// stdout) and logged. A missing or malformed head is a 502. A declared
// Content-Length is kept and enforced: extra output is dropped, and a short
// body aborts the response.
class CgiOutput {
 public:
  CgiOutput(Exchange& ex, std::string tag);

  // More of the script's output.
  void append(std::string_view data);
  // The output ended.
  void finish();
  // Room for more output (bounded buffering).
  bool wants_input() const;
  // Parses and sends what it can; true on progress.
  bool pump();

  bool head_sent() const noexcept { return head_sent_; }
  // The response is complete (or was aborted): nothing more to do.
  bool done() const noexcept { return done_; }
  // A 502 is due: the head was missing or malformed (before it was sent).
  bool bad_head() const noexcept { return bad_head_; }
  // The client went away or the transport refused the response.
  bool aborted() const noexcept { return aborted_; }
  bool finished() const noexcept { return eof_; }

 private:
  bool parse_head();

  Exchange& ex_;
  std::string tag_;
  std::string in_;
  bool eof_ = false;
  bool head_sent_ = false;
  bool done_ = false;
  bool bad_head_ = false;
  bool aborted_ = false;
  bool discard_ = false;  // HEAD, 204, 304: the body is not sent
  std::optional<uint64_t> remaining_;  // declared Content-Length left to send
  bool warned_extra_ = false;
};

}  // namespace ca
