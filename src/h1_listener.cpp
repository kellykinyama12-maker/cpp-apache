#include "h1_listener.h"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <format>

#include "exchange.h"
#include "h1_parser.h"
#include "router.h"

namespace ca {

namespace {

constexpr size_t kMaxConnections = 10000;
constexpr size_t kReadChunk = 16 * 1024;
// Unsent response bytes per connection; send_body accepts up to this.
constexpr size_t kMaxPendingOut = 256 * 1024;
// Unread request bytes per connection (pipelined requests or body) before
// reading pauses.
constexpr size_t kMaxPendingIn = 256 * 1024;

bool connection_header(std::string_view name) {
  // Framing and hop-by-hop fields are written by the transport.
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
         name == "transfer-encoding" || name == "upgrade" || name == "content-length";
}

bool safe_field(std::string_view s) { return s.find_first_of("\r\n") == std::string_view::npos; }

}  // namespace

class H1Listener::Conn {
 public:
  Conn(H1Listener& l, net::Socket s, const sockaddr_storage& peer, SSL* ssl, cq::Instant now)
      : l_(l), sock_(std::move(s)), ssl_(ssl), peer_(net::address_text(peer)), peer_port_(net::address_port(peer)),
        last_activity_(now) {
    phase_ = ssl_ ? Phase::Handshake : Phase::Head;
  }
  ~Conn() {
    // The handler may refer to the exchange; destroy it first.
    handler_.reset();
    ex_.reset();
    if (ssl_) SSL_free(ssl_);
    if (woken_) std::erase(l_.woken_, this);
  }

  // Exchange::wake(): process this connection after the poll.
  void wake() {
    if (woken_ || phase_ == Phase::Closed) return;
    woken_ = true;
    l_.woken_.push_back(this);
  }

  void run_woken(cq::Instant now) {
    woken_ = false;
    if (phase_ != Phase::Request) return;
    process(now);
    if (phase_ != Phase::Closed) flush(now);
  }

  short events() const {
    if (phase_ == Phase::Closed) return 0;
    short ev = 0;
    if (phase_ != Phase::Closing && !peer_eof_ && in_.size() - in_off_ < kMaxPendingIn) ev |= POLLIN;
    if (want_write_ || out_off_ < out_.size()) ev |= POLLOUT;
    if (phase_ == Phase::Handshake && !want_write_) ev |= POLLIN;
    return ev;
  }

  void on_events(short revents, cq::Instant now) {
    if (revents & (POLLERR | POLLNVAL)) {
      close_now();
      return;
    }
    if (revents & (POLLIN | POLLHUP)) read_more(now);
    if (phase_ != Phase::Closed) flush(now);
    if (phase_ != Phase::Closed) process(now);
    if (phase_ != Phase::Closed) flush(now);
  }

  void tick(cq::Instant now) {
    if (phase_ == Phase::Closed) return;
    // Idle keep-alive, slow handshakes and heads (slowloris), and clients
    // that stop sending a body or reading the response all end at the idle
    // timeout. A request waiting on its handler (an upstream) does not: the
    // handler has its own limits.
    const bool waiting_on_handler =
        phase_ == Phase::Request && out_off_ == out_.size() && (body_done_ || in_off_ < in_.size());
    if (waiting_on_handler) {
      last_activity_ = now;
    } else if (now - last_activity_ > std::chrono::seconds(l_.config_.idle_timeout_seconds)) {
      close_now();
      return;
    }
    if (phase_ == Phase::Request) {
      process(now);
      flush(now);
    }
  }

  void shutdown_soon(cq::Instant now) {
    // Idle connections close now; busy ones after their current response.
    if (phase_ == Phase::Head && in_off_ == in_.size() && !ex_) {
      phase_ = Phase::Closing;
      flush(now);
    }
  }

  bool closed() const noexcept { return phase_ == Phase::Closed; }
  net::socket_t socket() const noexcept { return sock_.get(); }

 private:
  class Ex;
  friend class Ex;
  enum class Phase : uint8_t { Handshake, Head, Request, Closing, Closed };

  void close_now() {
    if (phase_ == Phase::Closed) return;
    if (ex_ && !response_done_) cancelled_ = true;
    if (handler_) handler_->resume();  // lets it see the cancellation and clean up
    handler_.reset();
    ex_.reset();
    sock_.reset();
    phase_ = Phase::Closed;
  }

  // Reads what the socket has; marks EOF.
  void read_more(cq::Instant now) {
    char buf[kReadChunk];
    for (int i = 0; i < 16 && in_.size() - in_off_ < kMaxPendingIn; ++i) {
      int n = 0;
      if (ssl_) {
        if (phase_ == Phase::Handshake) return;  // the handshake reads for itself
        n = SSL_read(ssl_, buf, sizeof(buf));
        if (n <= 0) {
          const int err = SSL_get_error(ssl_, n);
          if (err == SSL_ERROR_WANT_READ) return;
          if (err == SSL_ERROR_WANT_WRITE) {
            want_write_ = true;
            return;
          }
          ERR_clear_error();
          peer_eof_ = true;
          return;
        }
      } else {
        n = static_cast<int>(recv(sock_.get(), buf, sizeof(buf), 0));
        if (n < 0) {
          if (!net::would_block(net::last_error())) peer_eof_ = true;
          return;
        }
        if (n == 0) {
          peer_eof_ = true;
          return;
        }
      }
      in_.append(buf, static_cast<size_t>(n));
      last_activity_ = now;
    }
  }

  void flush(cq::Instant now) {
    want_write_ = false;
    while (out_off_ < out_.size()) {
      const size_t len = std::min<size_t>(out_.size() - out_off_, 1 << 20);
      int n = 0;
      if (ssl_) {
        n = SSL_write(ssl_, out_.data() + out_off_, static_cast<int>(len));
        if (n <= 0) {
          const int err = SSL_get_error(ssl_, n);
          if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
            want_write_ = err == SSL_ERROR_WANT_WRITE;
            break;
          }
          ERR_clear_error();
          close_now();
          return;
        }
      } else {
        n = static_cast<int>(send(sock_.get(), out_.data() + out_off_, static_cast<int>(len), 0));
        if (n < 0) {
          if (net::would_block(net::last_error())) {
            want_write_ = true;
            break;
          }
          close_now();
          return;
        }
      }
      out_off_ += static_cast<size_t>(n);
      last_activity_ = now;
    }
    if (out_off_ == out_.size()) {
      out_.clear();
      out_off_ = 0;
    } else if (out_off_ > (1 << 16)) {
      out_.erase(0, out_off_);
      out_off_ = 0;
    }
    if (phase_ == Phase::Closing && out_.empty()) {
      if (ssl_) SSL_shutdown(ssl_);  // close_notify, best effort
      close_now();
    }
  }

  void process(cq::Instant now);
  void start_request(H1Head head);
  void start_error(int status);
  void finish_request();
  // The connection stays open after the current request.
  bool keep_going() const;

  H1Listener& l_;
  net::Socket sock_;
  SSL* ssl_;
  std::string peer_;
  uint16_t peer_port_;
  Phase phase_;
  cq::Instant last_activity_;
  std::string in_, out_;
  size_t in_off_ = 0, out_off_ = 0;
  bool peer_eof_ = false;
  bool want_write_ = false;
  bool woken_ = false;
  uint64_t requests_ = 0;

  // The current request.
  std::unique_ptr<Ex> ex_;
  std::unique_ptr<Handler> handler_;
  H1Head head_;
  bool head_sent_ = false;
  bool response_done_ = false;
  bool cancelled_ = false;
  bool close_after_ = false;
  bool body_done_ = false;
  uint64_t body_remaining_ = 0;  // Content-Length bytes not yet read
  uint64_t body_read_ = 0;
  ChunkedDecoder chunked_;
  bool continue_pending_ = false;
  enum class Framing : uint8_t { None, Length, Chunked, Close } framing_ = Framing::None;
  uint64_t out_remaining_ = 0;  // Content-Length bytes still to send
  bool head_only_ = false;
};

class H1Listener::Conn::Ex : public Exchange {
 public:
  explicit Ex(Conn& c) : c_(c) {}
  using Exchange::request_;

  Result<size_t> read_body(MutBytes out) override {
    if (c_.cancelled_) return std::unexpected(Error::StreamReset);
    if (c_.body_done_ || out.empty()) return size_t{0};
    if (c_.continue_pending_) {
      // The handler wants the body: let the client send it (RFC 9110 10.1.1).
      c_.continue_pending_ = false;
      if (!c_.head_sent_) c_.out_ += "HTTP/1.1 100 Continue\r\n\r\n";
    }
    const std::string_view avail(c_.in_.data() + c_.in_off_, c_.in_.size() - c_.in_off_);
    size_t n = 0;
    if (c_.head_.chunked) {
      std::string tmp;
      size_t consumed = 0;
      const auto st = c_.chunked_.decode(avail, tmp, out.size(), consumed);
      if (st == ChunkedDecoder::Status::Error) {
        c_.close_after_ = true;
        return std::unexpected(Error::InvalidFrame);
      }
      std::copy(tmp.begin(), tmp.end(), out.begin());
      n = tmp.size();
      c_.in_off_ += consumed;
      if (st == ChunkedDecoder::Status::Done) c_.body_done_ = true;
    } else {
      n = static_cast<size_t>(std::min<uint64_t>({out.size(), avail.size(), c_.body_remaining_}));
      std::copy(avail.begin(), avail.begin() + static_cast<std::ptrdiff_t>(n), out.begin());
      c_.in_off_ += n;
      c_.body_remaining_ -= n;
      if (c_.body_remaining_ == 0) c_.body_done_ = true;
    }
    c_.body_read_ += n;
    if (c_.body_read_ > c_.l_.config_.max_body) {
      c_.close_after_ = true;
      return std::unexpected(Error::ExcessiveLoad);
    }
    if (!c_.body_done_ && n == 0 && c_.peer_eof_) return std::unexpected(Error::StreamReset);
    return n;
  }
  bool body_complete() const override { return c_.body_done_; }

  Status send_head(int status, const Headers& headers, bool end) override {
    if (c_.head_sent_) return std::unexpected(Error::InvalidState);
    c_.head_sent_ = true;
    c_.continue_pending_ = false;
    status_ = status;
    const bool bodiless = c_.head_only_ || status == 204 || status == 304 || (status >= 100 && status < 200);
    std::string& o = c_.out_;
    o += std::format("HTTP/1.1 {} {}\r\n", status, reason_phrase(status));
    bool has_date = false, has_server = false, has_alt_svc = false;
    for (const auto& [name, value] : headers) {
      if (connection_header(name) || !safe_field(name) || !safe_field(value)) continue;
      has_date = has_date || name == "date";
      has_server = has_server || name == "server";
      has_alt_svc = has_alt_svc || name == "alt-svc";
      o += name;
      o += ": ";
      o += value;
      o += "\r\n";
    }
    if (!has_date) o += "date: " + http_date(std::chrono::system_clock::now()) + "\r\n";
    if (!has_server) o += "server: " + c_.l_.config_.server_software + "\r\n";
    if (!has_alt_svc) {
      if (auto alt = c_.l_.config_.alt_svc()) o += "alt-svc: " + *alt + "\r\n";
    }
    // Framing.
    const auto declared = headers.get("content-length");
    if (declared) {
      o += "content-length: " + std::string(*declared) + "\r\n";
      uint64_t n = 0;
      for (char ch : *declared) n = n * 10 + static_cast<uint64_t>(ch - '0');
      c_.framing_ = bodiless ? Framing::None : Framing::Length;
      c_.out_remaining_ = n;
    } else if (bodiless || end) {
      if (!bodiless) o += "content-length: 0\r\n";
      c_.framing_ = Framing::None;
    } else if (c_.head_.minor >= 1) {
      o += "transfer-encoding: chunked\r\n";
      c_.framing_ = Framing::Chunked;
    } else {
      c_.framing_ = Framing::Close;  // HTTP/1.0: the body ends at close
      c_.close_after_ = true;
    }
    if (!c_.keep_going()) {
      c_.close_after_ = true;
      o += "connection: close\r\n";
    } else if (c_.head_.minor == 0) {
      o += "connection: keep-alive\r\n";
    }
    o += "\r\n";
    if (end || c_.framing_ == Framing::None) c_.response_done_ = true;
    return {};
  }

  Result<size_t> send_body(Bytes data, bool end) override {
    if (c_.cancelled_) return std::unexpected(Error::StreamReset);
    if (!c_.head_sent_ || c_.response_done_) return std::unexpected(Error::InvalidState);
    const size_t pending = c_.out_.size() - c_.out_off_;
    if (pending >= kMaxPendingOut && !data.empty()) return size_t{0};
    size_t n = std::min(data.size(), kMaxPendingOut - std::min(pending, kMaxPendingOut));
    if (c_.framing_ == Framing::Length && n > c_.out_remaining_) n = static_cast<size_t>(c_.out_remaining_);
    const auto* p = reinterpret_cast<const char*>(data.data());
    if (c_.framing_ == Framing::Chunked && n > 0) {
      c_.out_ += std::format("{:x}\r\n", n);
      c_.out_.append(p, n);
      c_.out_ += "\r\n";
    } else if (c_.framing_ != Framing::None) {
      c_.out_.append(p, n);
    }
    if (c_.framing_ == Framing::Length) c_.out_remaining_ -= n;
    body_bytes_ += n;
    if (end && n == data.size()) {
      if (c_.framing_ == Framing::Chunked) c_.out_ += "0\r\n\r\n";
      // A response shorter than its Content-Length cannot be reused.
      if (c_.framing_ == Framing::Length && c_.out_remaining_ != 0) c_.close_after_ = true;
      c_.response_done_ = true;
    }
    return n;
  }

  void abort() override {
    // Close without a chunked terminator, so the client sees a truncated
    // response rather than a complete one.
    c_.close_after_ = true;
    c_.response_done_ = true;
    c_.framing_ = Framing::None;
  }
  bool cancelled() const override { return c_.cancelled_; }
  void wake() override { c_.wake(); }

 private:
  Conn& c_;
};

void H1Listener::Conn::start_request(H1Head head) {
  head_ = std::move(head);
  ex_ = std::make_unique<Ex>(*this);
  Request& r = ex_->request_;
  r.method = head_.method;
  r.target = head_.target;
  r.authority = head_.authority;
  r.scheme = ssl_ ? "https" : "http";
  r.protocol = head_.minor == 0 ? "HTTP/1.0" : "HTTP/1.1";
  r.peer = peer_;
  r.peer_port = peer_port_;
  for (const auto& [name, value] : head_.headers) r.headers.add(name, value);
  if (auto t = parse_target(r.target)) {
    r.path = std::move(t->path);
    r.raw_path = std::move(t->raw_path);
    r.query = std::move(t->query);
  }
  head_only_ = r.method == "HEAD";
  head_sent_ = response_done_ = cancelled_ = false;
  body_read_ = 0;
  chunked_ = ChunkedDecoder{};
  framing_ = Framing::None;
  if (head_.chunked) {
    body_done_ = false;
  } else {
    body_remaining_ = head_.content_length.value_or(0);
    body_done_ = body_remaining_ == 0;
  }
  continue_pending_ = head_.expect_continue && !body_done_;
  ++requests_;
  if (head_.content_length && *head_.content_length > l_.config_.max_body) {
    close_after_ = true;  // the body is never read
    handler_ = error_handler(*ex_, 413);
  } else {
    handler_ = route(l_.config_, l_.services_, *ex_);
  }
  phase_ = Phase::Request;
}

void H1Listener::Conn::start_error(int status) {
  // A head that could not be parsed: answer and close.
  H1Head h;
  h.method = "-";
  h.target = "-";
  start_request(std::move(h));
  close_after_ = true;
  handler_ = error_handler(*ex_, status);
}

bool H1Listener::Conn::keep_going() const {
  return head_.keep_alive && !close_after_ && !l_.stopping_ &&
         (l_.config_.max_requests == 0 || requests_ < l_.config_.max_requests);
}

void H1Listener::Conn::finish_request() {
  l_.access_log_.write(
      AccessEntry{&ex_->request(), ex_->status(), ex_->body_bytes_sent(), std::chrono::system_clock::now()});
  // An unread body would be parsed as the next request.
  if (!body_done_) close_after_ = true;
  const bool again = keep_going();
  handler_.reset();
  ex_.reset();
  if (in_off_ > 0) {
    in_.erase(0, in_off_);
    in_off_ = 0;
  }
  phase_ = again ? Phase::Head : Phase::Closing;
}

void H1Listener::Conn::process(cq::Instant now) {
  for (int guard = 0; guard < 64; ++guard) {
    switch (phase_) {
      case Phase::Closed: return;
      case Phase::Closing:
        flush(now);
        return;
      case Phase::Handshake: {
        const int rc = SSL_do_handshake(ssl_);
        if (rc == 1) {
          phase_ = Phase::Head;
          last_activity_ = now;
          read_more(now);
          continue;
        }
        const int err = SSL_get_error(ssl_, rc);
        if (err == SSL_ERROR_WANT_READ) return;
        if (err == SSL_ERROR_WANT_WRITE) {
          want_write_ = true;
          return;
        }
        ERR_clear_error();  // a failed handshake (bad client, scanner): just close
        close_now();
        return;
      }
      case Phase::Head: {
        const std::string_view avail(in_.data() + in_off_, in_.size() - in_off_);
        if (avail.empty()) {
          if (peer_eof_ || l_.stopping_) {
            phase_ = Phase::Closing;
            continue;
          }
          return;
        }
        auto r = parse_request_head(avail);
        if (r.status == H1ParseResult::Status::Incomplete) {
          if (peer_eof_) close_now();
          return;
        }
        if (r.status == H1ParseResult::Status::Error) {
          in_.clear();
          in_off_ = 0;
          start_error(r.error);
          continue;
        }
        in_off_ += r.consumed;
        start_request(std::move(r.head));
        continue;
      }
      case Phase::Request: {
        if (peer_eof_ && !body_done_) cancelled_ = true;
        const bool done = handler_->resume();
        if (!done) return;
        if (!response_done_) {
          // The handler ended without completing the response.
          ex_->abort();
        }
        finish_request();
        continue;
      }
    }
  }
}

H1Listener::H1Listener(const Config& config, const TlsContext* tls, AccessLog& access_log, Services& services)
    : config_(config), tls_(tls), access_log_(access_log), services_(services) {}

H1Listener::~H1Listener() = default;

std::expected<void, std::string> H1Listener::open() {
  auto s = net::listen_tcp(config_.address, config_.port);
  if (!s) return std::unexpected(s.error());
  listener_ = std::move(*s);
  return {};
}

void H1Listener::accept_all(cq::Instant now) {
  for (int i = 0; i < 64; ++i) {
    sockaddr_storage peer{};
    net::socklen_type len = sizeof(peer);
    net::Socket s(::accept(listener_.get(), reinterpret_cast<sockaddr*>(&peer), &len));
    if (!s.valid()) return;
    if (conns_.size() >= kMaxConnections || !net::set_nonblocking(s.get())) continue;  // closed
    int on = 1;
    setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof(on));
    SSL* ssl = nullptr;
    if (tls_) {
      ssl = SSL_new(tls_->get());
      if (!ssl || !SSL_set_fd(ssl, static_cast<int>(s.get()))) {
        SSL_free(ssl);
        continue;
      }
      SSL_set_accept_state(ssl);
    }
    conns_.push_back(std::make_unique<Conn>(*this, std::move(s), peer, ssl, now));
  }
}

void H1Listener::add_pollfds(std::vector<net::pollfd_t>& fds) {
  poll_base_ = fds.size();
  polled_.clear();
  if (listener_.valid()) {
    net::pollfd_t p{};
    p.fd = listener_.get();
    p.events = POLLIN;
    fds.push_back(p);
  }
  for (auto& c : conns_) {
    const short ev = c->events();
    if (ev == 0) continue;
    net::pollfd_t p{};
    p.fd = c->socket();
    p.events = ev;
    fds.push_back(p);
    polled_.push_back(c.get());
  }
}

void H1Listener::on_poll(const std::vector<net::pollfd_t>& fds, cq::Instant now) {
  size_t i = poll_base_;
  if (listener_.valid()) {
    if (fds[i].revents & POLLIN) accept_all(now);
    ++i;
  }
  for (Conn* c : polled_) {
    if (fds[i].revents) c->on_events(fds[i].revents, now);
    ++i;
  }
  conns_.remove_if([](const std::unique_ptr<Conn>& c) { return c->closed(); });
}

void H1Listener::on_tick(cq::Instant now) {
  for (auto& c : conns_) c->tick(now);
  conns_.remove_if([](const std::unique_ptr<Conn>& c) { return c->closed(); });
}

void H1Listener::run_woken(cq::Instant now) {
  if (woken_.empty()) return;
  // Processing may wake connections again; those run next time.
  std::vector<Conn*> batch;
  batch.swap(woken_);
  for (Conn* c : batch) c->run_woken(now);
  conns_.remove_if([](const std::unique_ptr<Conn>& c) { return c->closed(); });
}

void H1Listener::begin_shutdown(cq::Instant now) {
  stopping_ = true;
  listener_.reset();  // no new connections
  for (auto& c : conns_) c->shutdown_soon(now);
  conns_.remove_if([](const std::unique_ptr<Conn>& c) { return c->closed(); });
}

}  // namespace ca
