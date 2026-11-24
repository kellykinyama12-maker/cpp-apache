#pragma once

// Handlers that run scripts: CGI/1.1 programs and FastCGI responders. The
// base class owns what both share:
//   - the request body: a declared Content-Length is streamed and enforced
//     (never more, never less, which matters for HTTP/3 where the transport
//     does not check it); a body of unknown length (chunked HTTP/1.1, HTTP/3
//     without Content-Length) is read whole first, up to --max-body, so
//     CONTENT_LENGTH is always exact (php-cgi ignores a body without it);
//   - the response, through CgiOutput;
//   - --cgi-timeout for the whole run: 504 before the head, abort after;
//   - the script's stderr, logged line by line (bounded);
//   - cancellation: the backend is stopped when the client goes away.

#include <memory>
#include <string>

#include "cgi.h"
#include "config.h"
#include "cq/time.h"
#include "exchange.h"
#include "resolver.h"
#include "router.h"

namespace ca {

class ScriptHandler : public Handler {
 public:
  ~ScriptHandler() override = default;
  bool resume() final;

 protected:
  ScriptHandler(const Config& config, Services& services, Exchange& ex, Resolution res, std::string tag);

  // The body length is known: start the backend. False after fail().
  virtual bool start(cq::Instant now) = 0;
  // Non-blocking I/O with the backend; true on progress.
  virtual bool step(cq::Instant now) = 0;
  // Updates the reactor watches (events and deadline_).
  virtual void watch() = 0;
  // Stops the backend for good (timeout, cancellation, failure).
  virtual void stop() = 0;
  // Nothing more to do: the response is complete and the backend is done.
  virtual bool finished() const = 0;

  // Reads more of the request body into body_ (streamed bodies); true on
  // progress. May fail().
  bool pull_body();
  // An error response (or an abort once the head was sent); stops the
  // backend.
  void fail(int status);
  void log_stderr(std::string_view data);
  void flush_stderr();
  bool failed() const noexcept { return failed_; }

  const Config& config_;
  Services& services_;
  Exchange& ex_;
  Resolution res_;
  std::string tag_;
  CgiOutput out_;
  // Request body bytes waiting for the backend, and whether that is all.
  std::string body_;
  bool body_eof_ = false;
  uint64_t content_length_ = 0;
  cq::Instant deadline_{};

 private:
  enum class Phase : uint8_t { Start, Spooling, Running, Done };
  bool spool();

  Phase phase_ = Phase::Start;
  bool streaming_ = false;
  uint64_t received_ = 0;
  bool failed_ = false;
  std::unique_ptr<Handler> error_;
  std::string stderr_line_;
  size_t stderr_logged_ = 0;
};

std::unique_ptr<Handler> make_cgi_handler(const Config& config, Services& services, Exchange& ex,
                                          Resolution res);
std::unique_ptr<Handler> make_fastcgi_handler(const Config& config, Services& services, Exchange& ex,
                                              Resolution res);

}  // namespace ca
