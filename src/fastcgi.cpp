#include "fastcgi.h"

#include <array>

#include "log.h"
#include "net.h"
#include "reactor.h"
#include "script_handler.h"
#include "upstream.h"

namespace ca {

namespace fcgi {

void append_record(std::string& out, uint8_t type, uint16_t id, std::string_view content) {
  const size_t len = content.size();
  const size_t pad = (8 - len % 8) % 8;
  const char h[8] = {1,
                     static_cast<char>(type),
                     static_cast<char>(id >> 8),
                     static_cast<char>(id & 0xff),
                     static_cast<char>(len >> 8),
                     static_cast<char>(len & 0xff),
                     static_cast<char>(pad),
                     0};
  out.append(h, 8);
  out.append(content);
  out.append(pad, '\0');
}

void append_stream(std::string& out, uint8_t type, uint16_t id, std::string_view data) {
  while (!data.empty()) {
    const size_t n = std::min(data.size(), kMaxContent);
    append_record(out, type, id, data.substr(0, n));
    data.remove_prefix(n);
  }
}

void append_begin(std::string& out, uint16_t id, bool keep_conn) {
  const char body[8] = {0, 1 /* FCGI_RESPONDER */, static_cast<char>(keep_conn ? 1 : 0), 0, 0, 0, 0, 0};
  append_record(out, kBeginRequest, id, std::string_view(body, 8));
}

std::string encode_params(const Environment& env) {
  std::string out;
  auto length = [&](size_t n) {
    if (n < 128) {
      out += static_cast<char>(n);
    } else {
      out += static_cast<char>(((n >> 24) & 0x7f) | 0x80);
      out += static_cast<char>((n >> 16) & 0xff);
      out += static_cast<char>((n >> 8) & 0xff);
      out += static_cast<char>(n & 0xff);
    }
  };
  for (const auto& [k, v] : env) {
    length(k.size());
    length(v.size());
    out += k;
    out += v;
  }
  return out;
}

std::optional<size_t> parse_record(std::string_view in, Record& r) {
  if (in.size() < 8) return 0;
  const auto* p = reinterpret_cast<const uint8_t*>(in.data());
  if (p[0] != 1) return std::nullopt;
  const size_t len = (static_cast<size_t>(p[4]) << 8) | p[5];
  const size_t total = 8 + len + p[6];
  if (in.size() < total) return 0;
  r.type = p[1];
  r.id = static_cast<uint16_t>((p[2] << 8) | p[3]);
  r.content = in.substr(8, len);
  return total;
}

}  // namespace fcgi

namespace {

constexpr uint16_t kRequestId = 1;
constexpr size_t kBuffer = 64 * 1024;

class FastCgiHandler final : public ScriptHandler {
 public:
  FastCgiHandler(const Config& config, Services& services, Exchange& ex, Resolution res)
      : ScriptHandler(config, services, ex, std::move(res), "fastcgi " + ex.request().path),
        reactor_(*services.reactor),
        pool_(*services.upstreams),
        backend_(res_.script->fastcgi),
        keep_(config.fastcgi_pool > 0) {}
  ~FastCgiHandler() override {
    if (wait_) pool_.cancel_wait(*wait_);
    close(false);
    if (timer_) reactor_.remove(timer_);
  }

 private:
  enum class State : uint8_t { Idle, Waiting, Connecting, Active, Done };

  bool start(cq::Instant now) override;
  bool step(cq::Instant now) override;
  void watch() override;
  void stop() override {
    if (wait_) pool_.cancel_wait(*wait_);
    wait_.reset();
    close(state_ == State::Active && !ended_);
    state_ = State::Done;
  }
  bool finished() const override { return state_ == State::Done && out_.done(); }

  // Gets a connection: pooled, new, or (at the pool limit) later.
  bool acquire(cq::Instant now);
  bool connect_next(cq::Instant now);
  void attach(net::Socket s, bool reused, bool connected);
  // Closes the connection (ABORT_REQUEST first if asked) and frees its slot.
  void close(bool abort);
  void release(cq::Instant now);
  bool records();
  void backend_failed(std::string_view why, cq::Instant now);

  Reactor& reactor_;
  UpstreamPool& pool_;
  const Upstream& backend_;
  const bool keep_;
  State state_ = State::Idle;
  Reactor::Id timer_ = 0, watch_ = 0;
  std::optional<UpstreamPool::WaitId> wait_;
  size_t next_addr_ = 0;
  net::Socket sock_;
  bool counted_ = false;  // holds a pool slot
  bool reused_ = false, retried_ = false;
  std::string head_;  // BEGIN_REQUEST and PARAMS
  std::string wbuf_;
  size_t woff_ = 0;
  std::string rbuf_;
  bool stdin_done_ = false;
  bool ended_ = false;
  uint8_t protocol_status_ = 0;
  bool eof_ = false;
  bool response_bytes_ = false;
};

bool FastCgiHandler::start(cq::Instant now) {
  fcgi::append_begin(head_, kRequestId, keep_);
  fcgi::append_stream(head_, fcgi::kParams, kRequestId,
                      fcgi::encode_params(cgi_environment(config_, ex_.request(), res_, content_length_)));
  fcgi::append_record(head_, fcgi::kParams, kRequestId, {});
  timer_ = reactor_.add(net::kInvalid, 0, [&ex = ex_] { ex.wake(); });
  return acquire(now);
}

bool FastCgiHandler::acquire(cq::Instant now) {
  if (keep_) {
    if (auto s = pool_.take(backend_, now)) {
      counted_ = true;  // an idle connection already holds a slot
      attach(std::move(*s), true, true);
      return true;
    }
    if (!pool_.try_open(backend_, config_.fastcgi_pool)) {
      state_ = State::Waiting;
      wait_ = pool_.wait(backend_, [this] {
        wait_.reset();
        ex_.wake();
      });
      return true;
    }
    counted_ = true;
  }
  next_addr_ = 0;
  return connect_next(now);
}

bool FastCgiHandler::connect_next(cq::Instant) {
  const auto& addrs = pool_.addresses(backend_);
  for (; next_addr_ < addrs.size(); ++next_addr_) {
    bool connected = false;
    auto s = net::connect_tcp(addrs[next_addr_], connected);
    if (!s) {
      log_warn("{}: connect {}: {}", tag_, backend_.text, net::error_text(s.error()));
      continue;
    }
    attach(std::move(*s), false, connected);
    return true;
  }
  if (counted_) pool_.closed(backend_);
  counted_ = false;
  fail(502);
  return false;
}

void FastCgiHandler::attach(net::Socket s, bool reused, bool connected) {
  if (watch_) reactor_.remove(watch_);
  sock_ = std::move(s);
  reused_ = reused;
  state_ = connected ? State::Active : State::Connecting;
  wbuf_ = head_;
  woff_ = 0;
  rbuf_.clear();
  stdin_done_ = eof_ = response_bytes_ = false;
  watch_ = reactor_.add(sock_.get(), POLLOUT, [&ex = ex_] { ex.wake(); });
}

void FastCgiHandler::close(bool abort) {
  if (watch_) reactor_.remove(watch_);
  watch_ = 0;
  if (sock_.valid() && abort) {
    std::string rec;
    fcgi::append_record(rec, fcgi::kAbortRequest, kRequestId, {});
    (void)send(sock_.get(), rec.data(), static_cast<int>(rec.size()), 0);  // best effort
  }
  sock_.reset();
  if (counted_) pool_.closed(backend_);
  counted_ = false;
}

void FastCgiHandler::release(cq::Instant now) {
  const bool reusable = keep_ && ended_ && protocol_status_ == 0 && stdin_done_ && woff_ == wbuf_.size() &&
                        rbuf_.empty() && !eof_ && sock_.valid();
  if (reusable) {
    reactor_.remove(watch_);
    watch_ = 0;
    counted_ = false;  // the idle connection keeps the slot
    pool_.put(backend_, std::move(sock_), now);
  } else {
    close(false);
  }
  state_ = State::Done;
}

void FastCgiHandler::backend_failed(std::string_view why, cq::Instant now) {
  // A pooled connection the backend had closed: once more on a new one,
  // when the request can be replayed (no body).
  if (reused_ && !retried_ && !response_bytes_ && content_length_ == 0) {
    retried_ = true;
    if (watch_) reactor_.remove(watch_);
    watch_ = 0;
    sock_.reset();  // keeps the slot for the new connection
    next_addr_ = 0;
    connect_next(now);
    return;
  }
  flush_stderr();
  log_warn("{}: {} ({})", tag_, why, backend_.text);
  fail(502);
}

bool FastCgiHandler::records() {
  bool moved = false;
  size_t off = 0;
  while (off < rbuf_.size() && !ended_) {
    fcgi::Record r;
    auto n = fcgi::parse_record(std::string_view(rbuf_).substr(off), r);
    if (!n) {
      log_warn("{}: invalid FastCGI record from {}", tag_, backend_.text);
      fail(502);
      return true;
    }
    if (*n == 0) break;
    off += *n;
    moved = true;
    if (r.id != kRequestId) continue;
    switch (r.type) {
      case fcgi::kStdout: out_.append(r.content); break;
      case fcgi::kStderr: log_stderr(r.content); break;
      case fcgi::kEndRequest:
        ended_ = true;
        protocol_status_ = r.content.size() >= 5 ? static_cast<uint8_t>(r.content[4]) : 0;
        out_.finish();
        break;
      default: break;
    }
  }
  rbuf_.erase(0, off);
  if (ended_ && protocol_status_ != 0 && !out_.head_sent()) {
    // FCGI_CANT_MPX_CONN, FCGI_OVERLOADED, FCGI_UNKNOWN_ROLE.
    log_warn("{}: backend refused the request (protocol status {})", tag_, protocol_status_);
    fail(503);
  }
  return moved;
}

bool FastCgiHandler::step(cq::Instant now) {
  if (state_ == State::Waiting) {
    if (wait_) return false;
    return acquire(now) || true;
  }
  if (state_ == State::Connecting) {
    net::pollfd_t p{};
    p.fd = sock_.get();
    p.events = POLLOUT;
    if (net::poll(&p, 1, 0) <= 0) return false;
    if ((p.revents & (POLLERR | POLLHUP | POLLNVAL)) || !(p.revents & POLLOUT)) {
      const int err = net::socket_error(sock_.get());
      log_warn("{}: connect {}: {}", tag_, backend_.text, err ? net::error_text(err) : "failed");
      reactor_.remove(watch_);
      watch_ = 0;
      sock_.reset();
      ++next_addr_;
      connect_next(now);
      return true;
    }
    state_ = State::Active;
  }
  if (state_ != State::Active) return false;
  bool moved = false;

  // Request body as STDIN records, then the empty one that ends it.
  while (wbuf_.size() - woff_ < kBuffer && !stdin_done_ && (!body_.empty() || body_eof_)) {
    if (!body_.empty()) {
      const size_t n = std::min(body_.size(), fcgi::kMaxContent);
      fcgi::append_record(wbuf_, fcgi::kStdin, kRequestId, std::string_view(body_).substr(0, n));
      body_.erase(0, n);
    } else {
      fcgi::append_record(wbuf_, fcgi::kStdin, kRequestId, {});
      stdin_done_ = true;
    }
    moved = true;
  }
  while (woff_ < wbuf_.size() && !ended_) {
    const auto n = send(sock_.get(), wbuf_.data() + woff_, static_cast<int>(std::min<size_t>(wbuf_.size() - woff_, 1 << 20)), 0);
    if (n < 0) {
      const int err = net::last_error();
      if (net::would_block(err)) break;
      if (response_bytes_) {
        // The backend answered without reading everything: keep its response.
        wbuf_.clear();
        woff_ = 0;
        stdin_done_ = true;
        eof_ = true;  // not reusable
        break;
      }
      backend_failed("send: " + net::error_text(err), now);
      return true;
    }
    woff_ += static_cast<size_t>(n);
    moved = true;
  }
  if (woff_ == wbuf_.size()) {
    wbuf_.clear();
    woff_ = 0;
  }

  std::array<char, 16 * 1024> buf{};
  while (!eof_ && !ended_ && out_.wants_input() && rbuf_.size() < kBuffer) {
    const auto n = recv(sock_.get(), buf.data(), static_cast<int>(buf.size()), 0);
    if (n < 0) {
      if (net::would_block(net::last_error())) break;
      eof_ = true;
      break;
    }
    if (n == 0) {
      eof_ = true;
      break;
    }
    rbuf_.append(buf.data(), static_cast<size_t>(n));
    response_bytes_ = true;
    moved = true;
  }
  if (records()) moved = true;
  if (failed()) return true;
  if (eof_ && !ended_ && rbuf_.size() < 8) {
    if (!out_.head_sent()) {
      backend_failed(response_bytes_ ? "connection closed mid-response" : "connection closed", now);
    } else {
      log_warn("{}: connection closed before FCGI_END_REQUEST ({})", tag_, backend_.text);
      fail(502);  // aborts the response
    }
    return true;
  }
  if (out_.pump()) moved = true;
  if (out_.aborted()) {
    stop();
    return true;
  }
  if (out_.done() && ended_) {
    release(now);
    moved = true;
  }
  return moved;
}

void FastCgiHandler::watch() {
  if (timer_) reactor_.set_deadline(timer_, deadline_);
  if (!watch_) return;
  short ev = 0;
  if (state_ == State::Connecting) {
    ev = POLLOUT;
  } else if (state_ == State::Active) {
    if (woff_ < wbuf_.size()) ev |= POLLOUT;
    if (!eof_ && !ended_ && out_.wants_input() && rbuf_.size() < kBuffer) ev |= POLLIN;
  }
  reactor_.set_events(watch_, ev);
}

}  // namespace

std::unique_ptr<Handler> make_fastcgi_handler(const Config& config, Services& services, Exchange& ex,
                                              Resolution res) {
  return std::make_unique<FastCgiHandler>(config, services, ex, std::move(res));
}

}  // namespace ca
