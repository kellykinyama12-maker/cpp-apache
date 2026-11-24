#include "proxy_handler.h"

#include <algorithm>
#include <array>
#include <format>

#include "log.h"
#include "net.h"
#include "reactor.h"
#include "upstream.h"

namespace ca {

namespace {

using SteadyClock = std::chrono::steady_clock;

// Per direction: bytes buffered before the source is paused.
constexpr size_t kBuffer = 64 * 1024;
constexpr size_t kChunk = 16 * 1024;
constexpr auto kConnectTimeout = std::chrono::seconds(10);

bool hop_by_hop(std::string_view name) {
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" || name == "te" ||
         name == "trailer" || name == "transfer-encoding" || name == "upgrade" || name == "proxy-authenticate" ||
         name == "proxy-authorization";
}

bool listed(const std::vector<std::string>& options, std::string_view name) {
  return std::find(options.begin(), options.end(), name) != options.end();
}

bool field_value_ok(std::string_view v) {
  for (unsigned char c : v) {
    if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
  }
  return true;
}

bool idempotent(std::string_view method) {
  return method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "TRACE" || method == "PUT" ||
         method == "DELETE";
}

// All Content-Length values of a request, which must agree.
std::expected<std::optional<uint64_t>, int> declared_length(const Headers& h) {
  std::optional<uint64_t> length;
  for (auto v : h.get_all("content-length")) {
    if (v.empty() || v.size() > 18) return std::unexpected(400);
    uint64_t n = 0;
    for (char c : v) {
      if (c < '0' || c > '9') return std::unexpected(400);
      n = n * 10 + static_cast<uint64_t>(c - '0');
    }
    if (length && *length != n) return std::unexpected(400);
    length = n;
  }
  return length;
}

}  // namespace

const ProxyRoute* match_proxy_route(const Config& config, std::string_view path) {
  for (const auto& route : config.proxy_routes) {  // longest prefix first
    const std::string_view p = route.prefix;
    if (!path.starts_with(p)) continue;
    if (path.size() == p.size() || p.ends_with('/') || path[p.size()] == '/') return &route;
  }
  return nullptr;
}

bool has_dot_segment(std::string_view path) {
  size_t start = 0;
  while (start <= path.size()) {
    size_t end = path.find_first_of("/\\", start);
    if (end == std::string_view::npos) end = path.size();
    const std::string_view seg = path.substr(start, end - start);
    if (seg == "." || seg == "..") return true;
    start = end + 1;
  }
  return false;
}

std::expected<UpstreamRequest, int> build_upstream_request(const Request& r, const Upstream& u, bool body_empty) {
  UpstreamRequest out;
  std::string target = r.raw_path;
  if (!r.query.empty()) target += "?" + r.query;
  for (unsigned char c : target) {
    if (c <= 0x20 || c == 0x7f) return std::unexpected(400);
  }
  if (!is_field_name(r.method) || !field_value_ok(r.authority)) return std::unexpected(400);

  auto length = declared_length(r.headers);
  if (!length) return std::unexpected(length.error());
  const bool chunked_in = r.headers.contains("transfer-encoding");  // HTTP/1.1 only, validated there
  if (*length) {
    out.body = UpstreamRequest::Body::Length;
    out.length = **length;
  } else if (chunked_in || !body_empty) {
    out.body = UpstreamRequest::Body::Chunked;
  }

  std::string& h = out.head;
  h.reserve(512);
  h += r.method;
  h += ' ';
  h += target;
  h += " HTTP/1.1\r\nhost: ";
  h += u.host.find(':') != std::string::npos ? "[" + u.host + "]" : u.host;
  if (u.port != 80) h += ":" + std::to_string(u.port);
  h += "\r\n";

  const auto options = connection_options(r.headers);
  std::string forwarded_for, cookie;
  for (const auto& [name, value] : r.headers) {
    if (!is_field_name(name) || !field_value_ok(value)) return std::unexpected(400);
    if (hop_by_hop(name) || listed(options, name) || name == "host" || name == "content-length" ||
        name == "expect" || name == "x-forwarded-proto" || name == "x-forwarded-host")
      continue;
    if (name == "x-forwarded-for") {
      if (!forwarded_for.empty()) forwarded_for += ", ";
      forwarded_for += value;
      continue;
    }
    if (name == "cookie") {
      // HTTP/3 may split cookies into several fields (RFC 9114 section 4.2.1).
      if (!cookie.empty()) cookie += "; ";
      cookie += value;
      continue;
    }
    h += name;
    h += ": ";
    h += value;
    h += "\r\n";
  }
  if (!cookie.empty()) h += "cookie: " + cookie + "\r\n";
  if (!forwarded_for.empty()) forwarded_for += ", ";
  forwarded_for += r.peer;
  h += "x-forwarded-for: " + forwarded_for + "\r\n";
  h += "x-forwarded-proto: " + r.scheme + "\r\n";
  if (!r.authority.empty()) h += "x-forwarded-host: " + r.authority + "\r\n";
  switch (out.body) {
    case UpstreamRequest::Body::Length: h += "content-length: " + std::to_string(out.length) + "\r\n"; break;
    case UpstreamRequest::Body::Chunked: h += "transfer-encoding: chunked\r\n"; break;
    case UpstreamRequest::Body::None:
      // Some upstreams insist on a length for these.
      if (r.method == "POST" || r.method == "PUT" || r.method == "PATCH") h += "content-length: 0\r\n";
      break;
  }
  h += "\r\n";
  return out;
}

Headers client_response_headers(const H1ResponseHead& head) {
  Headers out;
  const auto options = connection_options(head.headers);
  for (const auto& [name, value] : head.headers) {
    if (hop_by_hop(name) || listed(options, name)) continue;
    out.add(name, value);
  }
  return out;
}

namespace {

class ProxyHandler final : public Handler {
 public:
  ProxyHandler(const Config& config, Services& services, Exchange& ex, const ProxyRoute& route)
      : config_(config), reactor_(*services.reactor), pool_(*services.upstreams), ex_(ex), route_(route) {}
  ~ProxyHandler() override { drop_upstream(); }

  bool resume() override;

 private:
  enum class State : uint8_t { Start, Connecting, Active, Done };
  struct Candidate {
    const Upstream* upstream;
    const net::Address* address;
  };

  bool start(cq::Instant now);
  // Connects to candidates_[next_], or a later one. False when none is left.
  bool connect_next(cq::Instant now, bool use_pool);
  void attach(net::Socket s, bool reused, bool connected, cq::Instant now);
  void drop_upstream();
  bool step(cq::Instant now);
  bool fill_request(cq::Instant now);
  bool write_upstream(cq::Instant now);
  bool read_upstream(cq::Instant now);
  bool parse_response(cq::Instant now);
  bool send_down();
  void complete(cq::Instant now);
  // An upstream failure: retry, answer `status`, or abort the response.
  void upstream_failed(std::string_view why, int status, cq::Instant now);
  void fail(int status);
  void update_watch();
  size_t down_pending() const { return down_.size() - down_off_; }
  size_t up_out_pending() const { return up_out_.size() - up_out_off_; }

  const Config& config_;
  Reactor& reactor_;
  UpstreamPool& pool_;
  Exchange& ex_;
  const ProxyRoute& route_;
  State state_ = State::Start;
  std::unique_ptr<Handler> error_;  // an error response in place of the upstream's

  UpstreamRequest request_;
  bool replayable_ = false;  // idempotent, no body: safe to send again
  bool is_head_ = false;
  std::vector<Candidate> candidates_;
  size_t next_ = 0;
  const Upstream* upstream_ = nullptr;

  // The current upstream connection.
  net::Socket sock_;
  Reactor::Id watch_ = 0;
  bool reused_ = false;
  bool retried_ = false;
  cq::Instant deadline_{};
  std::string up_out_;
  size_t up_out_off_ = 0;
  std::string up_in_;
  bool up_eof_ = false;
  bool response_bytes_ = false;  // anything read on this connection
  bool send_failed_ = false;

  // Request body, client to upstream.
  uint64_t body_forwarded_ = 0;
  bool request_done_ = false;

  // Response, upstream to client.
  bool head_parsed_ = false;
  H1ResponseHead resp_;
  ChunkedDecoder chunked_;
  uint64_t resp_remaining_ = 0;
  bool resp_body_done_ = false;
  std::string down_;
  size_t down_off_ = 0;
  bool client_head_sent_ = false;
  bool client_done_ = false;
};

bool ProxyHandler::resume() {
  if (error_) return error_->resume();
  if (state_ == State::Done) return true;
  if (ex_.cancelled()) {
    drop_upstream();
    state_ = State::Done;
    return true;
  }
  const cq::Instant now = SteadyClock::now();
  if (state_ == State::Start && !start(now)) return error_ ? error_->resume() : true;
  for (int i = 0; i < 64 && state_ != State::Done && !error_; ++i) {
    if (!step(now)) break;
  }
  if (!error_ && state_ != State::Done && now >= deadline_) {
    if (state_ == State::Connecting) {
      log_warn("proxy {}: connect timed out", upstream_->text);
      drop_upstream();
      ++next_;
      if (!connect_next(now, true)) fail(504);
    } else {
      upstream_failed("timed out", 504, now);
    }
  }
  if (error_) return error_->resume();
  if (state_ == State::Done) return true;
  update_watch();
  return false;
}

bool ProxyHandler::start(cq::Instant now) {
  const Request& r = ex_.request();
  is_head_ = r.method == "HEAD";
  if (has_dot_segment(r.path)) {
    fail(400);
    return false;
  }
  const bool body_empty = ex_.body_complete();
  for (const Upstream* u : pool_.order(route_)) {
    for (const auto& a : pool_.addresses(*u)) candidates_.push_back({u, &a});
  }
  if (candidates_.empty()) {
    fail(502);
    return false;
  }
  auto req = build_upstream_request(r, *candidates_.front().upstream, body_empty);
  if (!req) {
    fail(req.error());
    return false;
  }
  request_ = std::move(*req);
  if (request_.body == UpstreamRequest::Body::Length && request_.length > config_.max_body) {
    fail(413);
    return false;
  }
  replayable_ = idempotent(r.method) && request_.body == UpstreamRequest::Body::None;
  request_done_ = request_.body == UpstreamRequest::Body::None ||
                  (request_.body == UpstreamRequest::Body::Length && request_.length == 0);
  if (!connect_next(now, true)) {
    fail(502);
    return false;
  }
  return true;
}

bool ProxyHandler::connect_next(cq::Instant now, bool use_pool) {
  const Upstream* last = nullptr;
  for (; next_ < candidates_.size(); ++next_) {
    const Candidate& c = candidates_[next_];
    // The Host field names the upstream: rebuild the head when it changes.
    if (c.upstream != upstream_ && upstream_ != nullptr) {
      auto req = build_upstream_request(ex_.request(), *c.upstream, request_.body == UpstreamRequest::Body::None);
      if (req) request_.head = std::move(req->head);
    }
    upstream_ = c.upstream;
    if (use_pool && c.upstream != last) {
      if (auto s = pool_.take(*c.upstream, now)) {
        attach(std::move(*s), true, true, now);
        return true;
      }
    }
    last = c.upstream;
    bool connected = false;
    auto s = net::connect_tcp(*c.address, connected);
    if (!s) {
      log_warn("proxy {}: connect: {}", c.upstream->text, net::error_text(s.error()));
      continue;
    }
    attach(std::move(*s), false, connected, now);
    return true;
  }
  return false;
}

void ProxyHandler::attach(net::Socket s, bool reused, bool connected, cq::Instant now) {
  drop_upstream();
  sock_ = std::move(s);
  reused_ = reused;
  state_ = connected ? State::Active : State::Connecting;
  deadline_ = now + (connected ? std::chrono::seconds(config_.proxy_timeout_seconds)
                               : std::min<std::chrono::seconds>(kConnectTimeout,
                                                                std::chrono::seconds(config_.proxy_timeout_seconds)));
  up_out_ = request_.head;
  up_out_off_ = 0;
  up_in_.clear();
  up_eof_ = response_bytes_ = send_failed_ = false;
  watch_ = reactor_.add(sock_.get(), POLLOUT, [&ex = ex_] { ex.wake(); });
}

void ProxyHandler::drop_upstream() {
  if (watch_) reactor_.remove(watch_);
  watch_ = 0;
  sock_.reset();
}

bool ProxyHandler::step(cq::Instant now) {
  if (state_ == State::Connecting) {
    net::pollfd_t p{};
    p.fd = sock_.get();
    p.events = POLLOUT;
    if (net::poll(&p, 1, 0) <= 0) return false;
    const int err = (p.revents & (POLLERR | POLLHUP | POLLNVAL)) ? net::socket_error(sock_.get()) : 0;
    if ((p.revents & (POLLERR | POLLHUP | POLLNVAL)) || !(p.revents & POLLOUT)) {
      log_warn("proxy {}: connect: {}", upstream_->text, err ? net::error_text(err) : "failed");
      drop_upstream();
      ++next_;
      if (!connect_next(now, true)) fail(502);
      return true;
    }
    state_ = State::Active;
    deadline_ = now + std::chrono::seconds(config_.proxy_timeout_seconds);
    return true;
  }
  bool moved = fill_request(now);
  if (state_ != State::Active || error_) return true;
  moved |= write_upstream(now);
  if (state_ != State::Active || error_) return true;
  moved |= read_upstream(now);
  moved |= parse_response(now);
  if (state_ != State::Active || error_) return true;
  moved |= send_down();
  if (state_ != State::Active || error_) return true;
  if (client_done_) {
    complete(now);
    return true;
  }
  if (moved) deadline_ = now + std::chrono::seconds(config_.proxy_timeout_seconds);
  return moved;
}

bool ProxyHandler::fill_request(cq::Instant now) {
  if (request_done_ || send_failed_ || client_done_) return false;
  bool moved = false;
  std::array<uint8_t, kChunk> buf{};
  while (up_out_pending() < kBuffer) {
    auto n = ex_.read_body(buf);
    if (!n) {
      // A body over --max-body, a malformed one, or the client went away.
      drop_upstream();
      if (n.error() == Error::ExcessiveLoad) {
        fail(413);
      } else if (!client_head_sent_ && !ex_.cancelled() && n.error() != Error::StreamReset) {
        fail(400);
      } else {
        ex_.abort();
        state_ = State::Done;
      }
      return true;
    }
    if (*n > 0) {
      body_forwarded_ += *n;
      if ((request_.body == UpstreamRequest::Body::Length && body_forwarded_ > request_.length) ||
          body_forwarded_ > config_.max_body) {
        // More than the declared length must never reach the upstream: it
        // would be read as another request on the connection.
        drop_upstream();
        fail(request_.body == UpstreamRequest::Body::Length ? 400 : 413);
        return true;
      }
      const auto* p = reinterpret_cast<const char*>(buf.data());
      if (request_.body == UpstreamRequest::Body::Chunked) {
        up_out_ += std::format("{:x}\r\n", *n);
        up_out_.append(p, *n);
        up_out_ += "\r\n";
      } else {
        up_out_.append(p, *n);
      }
      moved = true;
      continue;
    }
    if (!ex_.body_complete()) break;
    if (request_.body == UpstreamRequest::Body::Length && body_forwarded_ != request_.length) {
      drop_upstream();
      if (client_head_sent_) {
        ex_.abort();
        state_ = State::Done;
      } else {
        fail(400);
      }
      return true;
    }
    if (request_.body == UpstreamRequest::Body::Chunked) up_out_ += "0\r\n\r\n";
    request_done_ = true;
    moved = true;
    break;
  }
  (void)now;
  return moved;
}

bool ProxyHandler::write_upstream(cq::Instant now) {
  bool moved = false;
  while (up_out_pending() > 0 && !send_failed_) {
    const size_t len = std::min<size_t>(up_out_pending(), 1 << 20);
    const auto n = send(sock_.get(), up_out_.data() + up_out_off_, static_cast<int>(len), 0);
    if (n < 0) {
      const int err = net::last_error();
      if (net::would_block(err)) break;
      if (response_bytes_) {
        // The upstream answered and stopped reading (an early error
        // response): deliver the response, but never reuse the connection.
        send_failed_ = true;
        up_out_.clear();
        up_out_off_ = 0;
        return true;
      }
      upstream_failed("send: " + net::error_text(err), 502, now);
      return true;
    }
    up_out_off_ += static_cast<size_t>(n);
    moved = true;
  }
  if (up_out_off_ == up_out_.size()) {
    up_out_.clear();
    up_out_off_ = 0;
  } else if (up_out_off_ > kBuffer) {
    up_out_.erase(0, up_out_off_);
    up_out_off_ = 0;
  }
  return moved;
}

bool ProxyHandler::read_upstream(cq::Instant now) {
  bool moved = false;
  std::array<char, kChunk> buf{};
  for (int i = 0; i < 8 && !up_eof_; ++i) {
    // Backpressure: stop reading while the client has not taken what we have.
    if (head_parsed_ && (down_pending() >= kBuffer || up_in_.size() >= kBuffer)) break;
    if (!head_parsed_ && up_in_.size() > 80 * 1024) break;
    const auto n = recv(sock_.get(), buf.data(), static_cast<int>(buf.size()), 0);
    if (n < 0) {
      const int err = net::last_error();
      if (net::would_block(err)) break;
      // A reset reads as the end; parse_response decides whether that is
      // a complete response.
      up_eof_ = true;
      moved = true;
      break;
    }
    if (n == 0) {
      up_eof_ = true;
      moved = true;
      break;
    }
    up_in_.append(buf.data(), static_cast<size_t>(n));
    response_bytes_ = true;
    moved = true;
  }
  (void)now;
  return moved;
}

bool ProxyHandler::parse_response(cq::Instant now) {
  bool moved = false;
  while (!head_parsed_) {
    if (up_in_.empty()) {
      if (up_eof_) {
        upstream_failed("closed without a response", 502, now);
        return true;
      }
      return moved;
    }
    auto r = parse_response_head(up_in_, is_head_);
    if (r.status == H1ResponseResult::Status::Incomplete) {
      if (up_eof_ || up_in_.size() > 80 * 1024) {
        upstream_failed("incomplete response head", 502, now);
        return true;
      }
      return moved;
    }
    if (r.status == H1ResponseResult::Status::Error || r.head.status == 101) {
      log_warn("proxy {}: invalid response head", upstream_->text);
      drop_upstream();
      fail(502);
      return true;
    }
    up_in_.erase(0, r.consumed);
    moved = true;
    if (r.head.status < 200) continue;  // 100 Continue, 103 Early Hints: not relayed
    head_parsed_ = true;
    resp_ = std::move(r.head);
    const bool no_body = resp_.body == H1ResponseHead::Body::None ||
                         (resp_.body == H1ResponseHead::Body::Length && *resp_.content_length == 0);
    if (resp_.body == H1ResponseHead::Body::Length) resp_remaining_ = *resp_.content_length;
    resp_body_done_ = no_body;
    if (!ex_.send_head(resp_.status, client_response_headers(resp_), no_body)) {
      drop_upstream();
      ex_.abort();
      state_ = State::Done;
      return true;
    }
    client_head_sent_ = true;
    if (no_body) client_done_ = true;
  }
  // Body bytes into down_, up to the buffer limit.
  bool stalled = false;
  while (!resp_body_done_ && !stalled && !up_in_.empty() && down_pending() < kBuffer) {
    const size_t room = kBuffer - down_pending();
    if (down_off_ > 0 && down_off_ == down_.size()) {
      down_.clear();
      down_off_ = 0;
    }
    switch (resp_.body) {
      case H1ResponseHead::Body::Length: {
        const size_t n = static_cast<size_t>(std::min<uint64_t>({resp_remaining_, up_in_.size(), room}));
        down_.append(up_in_, 0, n);
        up_in_.erase(0, n);
        resp_remaining_ -= n;
        if (resp_remaining_ == 0) resp_body_done_ = true;
        break;
      }
      case H1ResponseHead::Body::Chunked: {
        size_t consumed = 0;
        const auto st = chunked_.decode(up_in_, down_, room, consumed);
        up_in_.erase(0, consumed);
        if (st == ChunkedDecoder::Status::Error) {
          log_warn("proxy {}: invalid chunked response body", upstream_->text);
          drop_upstream();
          ex_.abort();
          state_ = State::Done;
          return true;
        }
        if (st == ChunkedDecoder::Status::Done) resp_body_done_ = true;
        stalled = consumed == 0;
        break;
      }
      case H1ResponseHead::Body::Close: {
        const size_t n = std::min(up_in_.size(), room);
        down_.append(up_in_, 0, n);
        up_in_.erase(0, n);
        break;
      }
      case H1ResponseHead::Body::None: resp_body_done_ = true; break;
    }
    moved = moved || !stalled;
  }
  if (!resp_body_done_ && up_eof_ && up_in_.empty()) {
    if (resp_.body == H1ResponseHead::Body::Close) {
      resp_body_done_ = true;
      moved = true;
    } else {
      log_warn("proxy {}: response body truncated", upstream_->text);
      drop_upstream();
      ex_.abort();
      state_ = State::Done;
      return true;
    }
  }
  return moved;
}

bool ProxyHandler::send_down() {
  if (!client_head_sent_ || client_done_) return false;
  bool moved = false;
  for (;;) {
    const size_t pending = down_pending();
    if (pending == 0 && !resp_body_done_) break;
    const auto data = Bytes(reinterpret_cast<const uint8_t*>(down_.data()) + down_off_, pending);
    auto n = ex_.send_body(data, resp_body_done_);
    if (!n) {
      drop_upstream();
      ex_.abort();
      state_ = State::Done;
      return true;
    }
    down_off_ += *n;
    if (*n > 0) moved = true;
    if (down_off_ < down_.size()) break;  // no more credit for now
    down_.clear();
    down_off_ = 0;
    if (resp_body_done_) {
      client_done_ = true;
      moved = true;
      break;
    }
  }
  return moved;
}

void ProxyHandler::complete(cq::Instant now) {
  const bool reusable = resp_.keep_alive && request_done_ && !send_failed_ && up_out_pending() == 0 &&
                        up_in_.empty() && !up_eof_ && resp_body_done_ && resp_.body != H1ResponseHead::Body::Close;
  if (reusable && sock_.valid()) {
    reactor_.remove(watch_);
    watch_ = 0;
    pool_.put(*upstream_, std::move(sock_), now);
  }
  drop_upstream();
  state_ = State::Done;
}

void ProxyHandler::upstream_failed(std::string_view why, int status, cq::Instant now) {
  log_warn("proxy {} {}: {}", ex_.request().method, upstream_ ? upstream_->text : "-", why);
  drop_upstream();
  if (!client_head_sent_ && !response_bytes_ && replayable_) {
    // A pooled connection the upstream had closed: once more on a new one.
    if (reused_ && !retried_) {
      retried_ = true;
      if (connect_next(now, false)) return;
    } else if (status != 504) {
      ++next_;
      if (connect_next(now, true)) return;
    }
  }
  if (client_head_sent_) {
    ex_.abort();
    state_ = State::Done;
  } else {
    fail(status);
  }
}

void ProxyHandler::fail(int status) {
  drop_upstream();
  state_ = State::Done;
  if (client_head_sent_) {
    ex_.abort();  // too late for an error response
    return;
  }
  error_ = error_handler(ex_, status);
}

void ProxyHandler::update_watch() {
  if (!watch_) return;
  short ev = 0;
  if (state_ == State::Connecting) {
    ev = POLLOUT;
  } else if (state_ == State::Active) {
    if (up_out_pending() > 0 && !send_failed_) ev |= POLLOUT;
    const bool want_read =
        !up_eof_ && (!head_parsed_ || (!resp_body_done_ && down_pending() < kBuffer && up_in_.size() < kBuffer));
    if (want_read) ev |= POLLIN;
  }
  reactor_.set_events(watch_, ev);
  reactor_.set_deadline(watch_, deadline_);
}

}  // namespace

std::unique_ptr<Handler> make_proxy_handler(const Config& config, Services& services, Exchange& ex,
                                            const ProxyRoute& route) {
  return std::make_unique<ProxyHandler>(config, services, ex, route);
}

}  // namespace ca
