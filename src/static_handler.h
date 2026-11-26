#pragma once

// Static files under the document root (RFC 9110 semantics): DirectoryIndex,
// directory redirects, MIME types, strong ETag and Last-Modified, conditional
// requests (If-Match, If-Unmodified-Since, If-None-Match, If-Modified-Since,
// If-Range), single byte ranges, HEAD, and the SPA fallback. Bodies are read
// from disk in bounded chunks as the transport accepts them.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "config.h"
#include "exchange.h"
#include "fsutil.h"
#include "resolver.h"

namespace ca {

// The response decided from the request and the file system.
struct StaticResponse {
  int status = 500;
  Headers headers;
  std::filesystem::path file;  // body comes from [offset, offset+length) of this file
  std::shared_ptr<File> handle;  // `file`, already open (from the resolver), if set
  std::shared_ptr<const std::string> content;  // `file`'s bytes in memory (static cache), if set
  uint64_t offset = 0;
  uint64_t length = 0;
  std::string body;  // or this small generated body
  bool send_body = true;  // false for HEAD, 304 and similar
};

// Pure decision: no I/O besides stat. Exposed for tests. A Script
// resolution is not static and yields 500.
StaticResponse plan_static(const Config& config, const Request& request, const Resolution& resolution);

class StaticHandler : public Handler {
 public:
  StaticHandler(const Config& config, Exchange& ex, Resolution resolution)
      : config_(config), ex_(ex), resolution_(std::move(resolution)) {}
  bool resume() override;

 private:
  enum class State { Start, Body, Done };
  bool fill();

  const Config& config_;
  Exchange& ex_;
  Resolution resolution_;
  State state_ = State::Start;
  StaticResponse plan_;
  File file_;
  std::shared_ptr<const std::string> content_;  // the body source when the file is in memory
  uint64_t offset_ = 0;
  uint64_t remaining_ = 0;
  std::vector<uint8_t> buf_;
  size_t buf_off_ = 0;
};

}  // namespace ca
