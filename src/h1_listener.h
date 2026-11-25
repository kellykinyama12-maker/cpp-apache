#pragma once

// HTTP/1.1 over TCP, with TLS (AWS-LC libssl) or plain. Persistent
// connections with pipelined requests handled in order, request bodies
// (Content-Length or chunked) read on demand with bounded buffering, response
// framing by Content-Length or chunked, Expect: 100-continue, Alt-Svc
// advertising HTTP/3, idle and header timeouts, and graceful shutdown.

#include <chrono>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "config.h"
#include "cq/time.h"
#include "log.h"
#include "net.h"
#include "router.h"
#include "tls_context.h"

namespace ca {

class H1Listener {
 public:
  // `tls` is null for plain HTTP. `listener` is this worker's listening
  // socket, or one that every worker polls (Windows).
  H1Listener(const Config& config, const TlsContext* tls, AccessLog& access_log, Services& services,
             std::shared_ptr<net::Socket> listener);
  ~H1Listener();

  // Adds the listening socket and every connection to `fds` (with the
  // events each needs) and remembers where they start.
  void add_pollfds(std::vector<net::pollfd_t>& fds);
  // Handles the results for the entries add_pollfds() added.
  void on_poll(const std::vector<net::pollfd_t>& fds, cq::Instant now);
  void on_tick(cq::Instant now);
  // Resumes the handlers that called Exchange::wake().
  void run_woken(cq::Instant now);
  void begin_shutdown(cq::Instant now);
  size_t connections() const noexcept { return conns_.size(); }

 private:
  class Conn;
  void accept_all(cq::Instant now);

  const Config& config_;
  const TlsContext* tls_;
  AccessLog& access_log_;
  Services& services_;
  std::shared_ptr<net::Socket> listener_;
  std::list<std::unique_ptr<Conn>> conns_;
  size_t poll_base_ = 0;
  std::vector<Conn*> polled_;
  std::vector<Conn*> woken_;
  bool stopping_ = false;
};

}  // namespace ca
