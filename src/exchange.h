#pragma once

// The seam between transports (HTTP/3, HTTP/1.1) and handlers (static files,
// reverse proxy). Handlers see requests and streaming operations only, never
// QUIC or TLS types.

#include <cstdint>
#include <memory>

#include "cq/bytes.h"
#include "cq/error.h"
#include "http.h"

namespace ca {

using cq::Bytes;
using cq::Error;
using cq::MutBytes;
using cq::Result;
using cq::Status;

class Exchange {
 public:
  virtual ~Exchange() = default;

  Request& request() noexcept { return request_; }
  const Request& request() const noexcept { return request_; }

  // Request body bytes that have arrived; 0 when none is buffered. Unread
  // bytes stay under the transport's flow control.
  virtual Result<size_t> read_body(MutBytes out) = 0;
  // The whole request body has been read.
  virtual bool body_complete() const = 0;

  // Status and headers, once. `end`: no body follows. The transport adds
  // Date and Server (and Alt-Svc on HTTP/1.1).
  virtual Status send_head(int status, const Headers& headers, bool end) = 0;
  // Accepts a prefix of `data`, possibly none: the handler is resumed when
  // more can be sent. `end` applies only when all of `data` is accepted.
  virtual Result<size_t> send_body(Bytes data, bool end) = 0;
  // Ends the response abnormally (stream reset / connection close), for
  // failures after the head was sent.
  virtual void abort() = 0;
  // The client went away or reset the request.
  virtual bool cancelled() const = 0;
  // Resumes the handler from the loop soon, e.g. when a socket it owns
  // becomes ready. Safe to call more than once.
  virtual void wake() = 0;

  // For the access log.
  int status() const noexcept { return status_; }
  uint64_t body_bytes_sent() const noexcept { return body_bytes_; }

 protected:
  Request request_;
  int status_ = 0;
  uint64_t body_bytes_ = 0;
};

class Handler {
 public:
  virtual ~Handler() = default;
  // Called once the request head is complete, then whenever body data
  // arrives, send credit returns or the exchange is cancelled. Returns true
  // when the handler has finished (its response is complete or aborted).
  virtual bool resume() = 0;
};

}  // namespace ca
