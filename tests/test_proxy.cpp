#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "h1_parser.h"
#include "net.h"
#include "proxy_handler.h"
#include "reactor.h"
#include "upstream.h"

using namespace ca;
using namespace std::chrono_literals;

namespace {

const net::Init winsock;

H1ResponseHead response(std::string_view text, bool head_request = false) {
  auto r = parse_response_head(text, head_request);
  REQUIRE(r.status == H1ResponseResult::Status::Done);
  return r.head;
}

bool response_error(std::string_view text) {
  return parse_response_head(text, false).status == H1ResponseResult::Status::Error;
}

Request get(std::string path) {
  Request r;
  r.method = "GET";
  r.raw_path = path;
  r.path = path;
  r.target = path;
  r.authority = "example.com";
  r.scheme = "https";
  r.protocol = "HTTP/3";
  r.peer = "192.0.2.7";
  return r;
}

void set_blocking(net::socket_t s) {
#ifdef _WIN32
  u_long off = 0;
  ioctlsocket(s, FIONBIO, &off);
#else
  fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) & ~O_NONBLOCK);
#endif
}

// One accepted connection on the scripted upstream, with buffered reads.
class Peer {
 public:
  explicit Peer(net::socket_t s) : s_(s) {}
  // The next request head, or "" at EOF.
  std::string head() {
    for (;;) {
      if (auto end = buf_.find("\r\n\r\n"); end != std::string::npos) {
        std::string h = buf_.substr(0, end + 4);
        buf_.erase(0, end + 4);
        return h;
      }
      if (!fill()) return {};
    }
  }
  std::string exactly(size_t n) {
    while (buf_.size() < n && fill()) {
    }
    std::string out = buf_.substr(0, std::min(n, buf_.size()));
    buf_.erase(0, out.size());
    return out;
  }
  // A chunked body, decoded.
  std::string chunked() {
    std::string out;
    for (;;) {
      size_t eol;
      while ((eol = buf_.find("\r\n")) == std::string::npos) {
        if (!fill()) return out;
      }
      const size_t n = std::stoul(buf_.substr(0, eol), nullptr, 16);
      buf_.erase(0, eol + 2);
      out += exactly(n);
      exactly(2);
      if (n == 0) return out;
    }
  }
  bool send_all(std::string_view data) {
    while (!data.empty()) {
      const auto n = ::send(s_, data.data(), static_cast<int>(data.size()), 0);
      if (n <= 0) return false;
      data.remove_prefix(static_cast<size_t>(n));
    }
    return true;
  }

 private:
  bool fill() {
    char b[4096];
    const auto n = ::recv(s_, b, sizeof(b), 0);
    if (n <= 0) return false;
    buf_.append(b, static_cast<size_t>(n));
    return true;
  }
  net::socket_t s_;
  std::string buf_;
};

// A loopback HTTP/1.1 upstream running `script` for each connection (its
// index counts from 0) on its own thread.
class TestUpstream {
 public:
  using Script = std::function<void(Peer&, int)>;
  explicit TestUpstream(Script script) : script_(std::move(script)) {
    auto s = net::listen_tcp("127.0.0.1", 0);
    REQUIRE(s);
    listener_ = std::move(*s);
    sockaddr_storage a{};
    net::socklen_type len = sizeof(a);
    getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(reinterpret_cast<sockaddr_in&>(a).sin_port);
    thread_ = std::thread([this] { run(); });
  }
  ~TestUpstream() {
    stop_ = true;
    thread_.join();
    for (auto& t : workers_) t.join();
  }
  void record(std::string h) {
    std::lock_guard lock(mu_);
    heads_.push_back(std::move(h));
  }
  std::vector<std::string> heads() {
    std::lock_guard lock(mu_);
    return heads_;
  }

  uint16_t port = 0;
  std::atomic<int> accepts{0};
  std::atomic<int> closed{0};

 private:
  void run() {
    while (!stop_) {
      net::pollfd_t p{};
      p.fd = listener_.get();
      p.events = POLLIN;
      if (net::poll(&p, 1, 20) <= 0) continue;
      net::socket_t c = ::accept(listener_.get(), nullptr, nullptr);
      if (c == net::kInvalid) continue;
      set_blocking(c);
      const int index = accepts++;
      workers_.emplace_back([this, c, index] {
        net::Socket owned(c);
        Peer peer(c);
        script_(peer, index);
        ++closed;
      });
    }
  }

  Script script_;
  net::Socket listener_;
  std::thread thread_;
  std::vector<std::thread> workers_;
  std::atomic<bool> stop_{false};
  std::mutex mu_;
  std::vector<std::string> heads_;
};

// The client side of a proxied request.
class ProxyExchange : public Exchange {
 public:
  explicit ProxyExchange(Request r, std::vector<std::string> request_body = {}, size_t credit = SIZE_MAX)
      : chunks_(std::move(request_body)), credit_(credit) {
    request_ = std::move(r);
  }
  Result<size_t> read_body(MutBytes out) override {
    if (next_ == chunks_.size()) return size_t{0};
    const std::string& c = chunks_[next_++];
    std::copy(c.begin(), c.end(), out.begin());
    return c.size();
  }
  bool body_complete() const override { return next_ == chunks_.size(); }
  Status send_head(int status, const Headers& headers, bool end) override {
    status_ = status;
    head = headers;
    ended = end;
    return {};
  }
  Result<size_t> send_body(Bytes data, bool end) override {
    if (cancel) return std::unexpected(Error::StreamReset);
    const size_t n = std::min(data.size(), credit_);
    body.append(reinterpret_cast<const char*>(data.data()), n);
    body_bytes_ += n;
    if (end && n == data.size()) ended = true;
    return n;
  }
  void abort() override { aborted = true; }
  bool cancelled() const override { return cancel; }
  void wake() override {}

  Headers head;
  std::string body;
  bool ended = false;
  bool aborted = false;
  bool cancel = false;

 private:
  std::vector<std::string> chunks_;
  size_t next_ = 0;
  size_t credit_;
};

// A server loop for one handler at a time.
struct Loop {
  explicit Loop(std::vector<std::vector<uint16_t>> routes) {
    for (auto& ports : routes) {
      ProxyRoute r;
      r.prefix = "/api" + std::to_string(config.proxy_routes.size());
      for (uint16_t p : ports) r.upstreams.push_back(Upstream{"127.0.0.1", p, "http://127.0.0.1:" + std::to_string(p)});
      config.proxy_routes.push_back(std::move(r));
    }
    REQUIRE(pool.resolve());
    services.reactor = &reactor;
    services.upstreams = &pool;
  }
  // Runs a request on route `i` until its handler finishes.
  bool run(ProxyExchange& ex, size_t i = 0, std::chrono::milliseconds limit = 10s,
           const std::function<void()>& each = {}) {
    auto h = make_proxy_handler(config, services, ex, config.proxy_routes[i]);
    const auto until = std::chrono::steady_clock::now() + limit;
    bool done = h->resume();
    while (!done && std::chrono::steady_clock::now() < until) {
      std::vector<net::pollfd_t> fds;
      reactor.add_pollfds(fds);
      if (fds.empty()) {
        std::this_thread::sleep_for(2ms);
      } else {
        net::poll(fds.data(), fds.size(), 20);
        reactor.on_poll(fds);
      }
      reactor.on_tick(std::chrono::steady_clock::now());
      if (each) each();
      done = h->resume();  // spurious resumes must be harmless
    }
    h.reset();
    CHECK(reactor.size() == 0);  // the handler released its socket
    return done;
  }

  Config config;
  Reactor reactor;
  UpstreamPool pool{config};
  Services services;
};

// A port nothing listens on.
uint16_t closed_port() {
  auto s = net::listen_tcp("127.0.0.1", 0);
  REQUIRE(s);
  sockaddr_storage a{};
  net::socklen_type len = sizeof(a);
  getsockname(s->get(), reinterpret_cast<sockaddr*>(&a), &len);
  return ntohs(reinterpret_cast<sockaddr_in&>(a).sin_port);
}

void keep_alive_hello(Peer& p, TestUpstream& up) {
  for (;;) {
    std::string h = p.head();
    if (h.empty()) return;
    up.record(h);
    if (!p.send_all("HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: x-drop\r\nx-drop: 1\r\nx-up: yes\r\n"
                    "set-cookie: a=1\r\nset-cookie: b=2\r\n\r\nhello"))
      return;
  }
}

}  // namespace

TEST_CASE("Upstream response heads are parsed strictly", "[proxy]") {
  auto ok = response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-A: 1\r\n\r\nabc");
  CHECK(ok.status == 200);
  CHECK(ok.body == H1ResponseHead::Body::Length);
  CHECK(*ok.content_length == 3);
  CHECK(ok.keep_alive);

  CHECK(response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").body == H1ResponseHead::Body::Chunked);
  auto close = response("HTTP/1.1 200 OK\r\n\r\n");
  CHECK(close.body == H1ResponseHead::Body::Close);
  CHECK_FALSE(close.keep_alive);
  CHECK(response("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").body == H1ResponseHead::Body::Close);
  CHECK(response("HTTP/1.1 204 No Content\r\n\r\n").body == H1ResponseHead::Body::None);
  CHECK(response("HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n").body == H1ResponseHead::Body::None);
  CHECK(response("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", true).body == H1ResponseHead::Body::None);
  CHECK(response("HTTP/1.1 100 Continue\r\n\r\n").status == 100);
  CHECK(response("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n").status == 200);  // empty reason
  CHECK_FALSE(response("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").keep_alive);
  CHECK(response("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n").keep_alive);
  CHECK_FALSE(response("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").keep_alive);
  CHECK(parse_response_head("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n", false).status ==
        H1ResponseResult::Status::Incomplete);

  // Anything another hop could frame differently.
  CHECK(response_error("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200 OK\r\nContent-Length: 3x\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200 OK\r\nX-A : 1\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200 OK\r\nX-A: 1\rX-B: 2\r\n\r\n"));
  CHECK(response_error("HTTP/2 200 OK\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 20 OK\r\n\r\n"));
  CHECK(response_error("HTTP/1.1 200OK\r\n\r\n"));
}

TEST_CASE("Proxy routes match whole path segments, longest first", "[proxy]") {
  Config c;
  for (const char* p : {"/api/v2", "/api", "/static/"}) c.proxy_routes.push_back(ProxyRoute{p, {}});
  CHECK(match_proxy_route(c, "/api")->prefix == "/api");
  CHECK(match_proxy_route(c, "/api/x")->prefix == "/api");
  CHECK(match_proxy_route(c, "/api/v2/x")->prefix == "/api/v2");
  CHECK(match_proxy_route(c, "/api/v2x")->prefix == "/api");
  CHECK(match_proxy_route(c, "/apix") == nullptr);  // dart-apache A2
  CHECK(match_proxy_route(c, "/static/a")->prefix == "/static/");
  CHECK(match_proxy_route(c, "/static") == nullptr);
  CHECK(match_proxy_route(c, "/") == nullptr);

  CHECK(has_dot_segment("/api/../admin"));
  CHECK(has_dot_segment("/api/./x"));
  CHECK(has_dot_segment("/api/.."));
  CHECK(has_dot_segment("/api\\..\\admin"));
  CHECK_FALSE(has_dot_segment("/api/..x/.y/a..b"));
}

TEST_CASE("Upstream requests drop hop-by-hop fields and add X-Forwarded-*", "[proxy]") {
  const Upstream u{"10.0.0.5", 8080, "http://10.0.0.5:8080"};
  Request r = get("/api/a%20b");
  r.query = "q=1";
  r.headers.add("connection", "keep-alive, x-secret");
  r.headers.add("x-secret", "1");
  r.headers.add("keep-alive", "timeout=5");
  r.headers.add("te", "trailers");
  r.headers.add("upgrade", "websocket");
  r.headers.add("proxy-authorization", "Basic x");
  r.headers.add("host", "example.com");
  r.headers.add("expect", "100-continue");
  r.headers.add("x-forwarded-for", "198.51.100.1");
  r.headers.add("x-forwarded-proto", "http");
  r.headers.add("cookie", "a=1");
  r.headers.add("cookie", "b=2");
  r.headers.add("accept", "*/*");
  auto req = build_upstream_request(r, u, true);
  REQUIRE(req);
  CHECK(req->body == UpstreamRequest::Body::None);
  CHECK(req->head ==
        "GET /api/a%20b?q=1 HTTP/1.1\r\n"
        "host: 10.0.0.5:8080\r\n"
        "accept: */*\r\n"
        "cookie: a=1; b=2\r\n"
        "x-forwarded-for: 198.51.100.1, 192.0.2.7\r\n"
        "x-forwarded-proto: https\r\n"
        "x-forwarded-host: example.com\r\n"
        "\r\n");

  // Framing: the declared length, else chunked unless the body is known empty.
  Request post = get("/api");
  post.method = "POST";
  CHECK(build_upstream_request(post, u, true)->head.find("content-length: 0\r\n") != std::string::npos);
  CHECK(build_upstream_request(post, u, false)->body == UpstreamRequest::Body::Chunked);
  post.headers.add("content-length", "12");
  auto sized = build_upstream_request(post, u, false);
  CHECK(sized->body == UpstreamRequest::Body::Length);
  CHECK(sized->length == 12);
  post.headers.add("content-length", "13");
  CHECK(build_upstream_request(post, u, false).error() == 400);

  // Nothing that could split the request reaches the upstream.
  Request bad = get("/api");
  bad.headers.add("x a", "1");
  CHECK(build_upstream_request(bad, u, true).error() == 400);
  Request ctl = get("/api");
  ctl.headers.add("x-a", "1\x01");
  CHECK(build_upstream_request(ctl, u, true).error() == 400);
  Request space = get("/api/a b");
  CHECK(build_upstream_request(space, u, true).error() == 400);

  const Upstream v6{"::1", 80, "http://[::1]"};
  CHECK(build_upstream_request(get("/"), v6, true)->head.find("host: [::1]\r\n") != std::string::npos);
}

TEST_CASE("Upstream responses lose hop-by-hop fields only", "[proxy]") {
  auto h = client_response_headers(response(
      "HTTP/1.1 200 OK\r\nConnection: x-a\r\nX-A: 1\r\nKeep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\n"
      "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nServer: up\r\n\r\n"));
  CHECK_FALSE(h.contains("connection"));
  CHECK_FALSE(h.contains("x-a"));
  CHECK_FALSE(h.contains("keep-alive"));
  CHECK_FALSE(h.contains("transfer-encoding"));
  CHECK(h.get_all("set-cookie").size() == 2);
  CHECK(h.get("server") == "up");
}

TEST_CASE("Proxy forwards and reuses the upstream connection", "[proxy][loopback]") {
  TestUpstream up([&](Peer& p, int) { keep_alive_hello(p, up); });
  Loop loop({{up.port}});
  for (int i = 0; i < 3; ++i) {
    ProxyExchange ex(get("/api0/x"));
    REQUIRE(loop.run(ex));
    CHECK(ex.status() == 200);
    CHECK(ex.body == "hello");
    CHECK(ex.ended);
    CHECK(ex.head.get("x-up") == "yes");
    CHECK_FALSE(ex.head.contains("x-drop"));
    CHECK(ex.head.get_all("set-cookie").size() == 2);
    CHECK(ex.head.get("content-length") == "5");
  }
  CHECK(up.accepts == 1);
  CHECK(loop.pool.idle() == 1);
  const auto heads = up.heads();
  REQUIRE(heads.size() == 3);
  CHECK(heads[0].starts_with("GET /api0/x HTTP/1.1\r\nhost: 127.0.0.1:" + std::to_string(up.port) + "\r\n"));
  CHECK(heads[0].find("x-forwarded-for: 192.0.2.7\r\n") != std::string::npos);
}

TEST_CASE("Proxy streams large chunked responses with backpressure", "[proxy][loopback]") {
  std::string expected;
  for (int i = 0; i < 1024; ++i) expected += std::string(1000, static_cast<char>('a' + i % 26));
  TestUpstream up([&](Peer& p, int) {
    if (p.head().empty()) return;
    p.send_all("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
    for (size_t off = 0; off < expected.size(); off += 1000) {
      if (!p.send_all("3e8\r\n" + expected.substr(off, 1000) + "\r\n")) return;
    }
    p.send_all("0\r\nx-trailer: 1\r\n\r\n");
    p.head();  // until the proxy closes or reuses
  });
  Loop loop({{up.port}});
  ProxyExchange ex(get("/api0/big"), {}, 777);  // small client credit per call
  REQUIRE(loop.run(ex));
  CHECK(ex.status() == 200);
  CHECK(ex.body.size() == expected.size());
  CHECK(ex.body == expected);
  CHECK(ex.ended);
  CHECK_FALSE(ex.head.contains("transfer-encoding"));
  CHECK(loop.pool.idle() == 1);
}

TEST_CASE("Proxy streams request bodies and enforces the declared length", "[proxy][loopback]") {
  TestUpstream up([&](Peer& p, int) {
    for (;;) {
      std::string h = p.head();
      if (h.empty()) return;
      std::string body;
      if (h.find("transfer-encoding: chunked") != std::string::npos) {
        body = p.chunked();
      } else if (auto at = h.find("content-length: "); at != std::string::npos) {
        body = p.exactly(std::stoul(h.substr(at + 16)));
      }
      up.record(body);
      p.send_all("HTTP/1.1 200 OK\r\ncontent-length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    }
  });
  Loop loop({{up.port}});
  Request sized = get("/api0/upload");
  sized.method = "POST";
  sized.headers.add("content-length", "6");
  ProxyExchange a(sized, {"abc", "def"});
  REQUIRE(loop.run(a));
  CHECK(a.status() == 200);
  CHECK(a.body == "abcdef");

  Request unsized = get("/api0/upload");
  unsized.method = "POST";
  ProxyExchange b(unsized, {"chunk-1|", "chunk-2"});
  REQUIRE(loop.run(b));
  CHECK(b.body == "chunk-1|chunk-2");

  // An HTTP/3 client whose DATA exceeds its Content-Length.
  Request lying = get("/api0/upload");
  lying.method = "POST";
  lying.headers.add("content-length", "3");
  ProxyExchange c(lying, {"abc", "GET /admin HTTP/1.1\r\n\r\n"});
  REQUIRE(loop.run(c));
  CHECK(c.status() == 400);
  // ... or falls short of it.
  ProxyExchange d(lying, {"ab"});
  REQUIRE(loop.run(d));
  CHECK(d.status() == 400);
  std::this_thread::sleep_for(100ms);
  const auto bodies = up.heads();
  CHECK(bodies == std::vector<std::string>{"abcdef", "chunk-1|chunk-2"});
}

TEST_CASE("Proxy fails over, retries stale connections and reports errors", "[proxy][loopback]") {
  TestUpstream up([&](Peer& p, int index) {
    if (index == 0) {
      // Serves one response, then drops the next request unanswered (the
      // upstream's keep-alive timeout racing the proxy's reuse).
      if (p.head().empty()) return;
      p.send_all("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
      p.head();
      return;
    }
    keep_alive_hello(p, up);
  });
  const uint16_t dead = closed_port();
  Loop loop({{up.port}, {dead, up.port}, {dead}});

  ProxyExchange first(get("/api0/a"));
  REQUIRE(loop.run(first));
  CHECK(first.body == "ok");
  ProxyExchange retried(get("/api0/b"));
  REQUIRE(loop.run(retried));
  CHECK(retried.status() == 200);
  CHECK(retried.body == "hello");
  CHECK(up.accepts == 2);

  ProxyExchange failover(get("/api1/c"));
  REQUIRE(loop.run(failover, 1));
  CHECK(failover.status() == 200);

  ProxyExchange refused(get("/api2/d"));
  REQUIRE(loop.run(refused, 2));
  CHECK(refused.status() == 502);

  ProxyExchange dots(get("/api0/../secret"));
  REQUIRE(loop.run(dots));
  CHECK(dots.status() == 400);
}

TEST_CASE("Proxy times out a silent upstream and stops on cancellation", "[proxy][loopback]") {
  std::atomic<bool> release{false};
  TestUpstream up([&](Peer& p, int index) {
    if (p.head().empty()) return;
    if (index == 0) {
      while (!release) std::this_thread::sleep_for(10ms);  // never answers
      return;
    }
    // Streams until the proxy goes away.
    p.send_all("HTTP/1.1 200 OK\r\ncontent-length: 100000000\r\n\r\n");
    const std::string block(16384, 'x');
    while (p.send_all(block)) {
    }
  });
  Loop loop({{up.port}});
  loop.config.proxy_timeout_seconds = 1;
  ProxyExchange slow(get("/api0/slow"));
  const auto t0 = std::chrono::steady_clock::now();
  REQUIRE(loop.run(slow));
  CHECK(slow.status() == 504);
  CHECK(std::chrono::steady_clock::now() - t0 < 3s);
  release = true;

  ProxyExchange cancelled(get("/api0/stream"));
  REQUIRE(loop.run(cancelled, 0, 10s, [&] {
    if (cancelled.body.size() > 100000) cancelled.cancel = true;
  }));
  CHECK(cancelled.status() == 200);
  CHECK_FALSE(cancelled.ended);
  for (int i = 0; i < 200 && up.closed < 2; ++i) std::this_thread::sleep_for(10ms);
  CHECK(up.closed == 2);  // the upstream saw the connection close
  CHECK(loop.pool.idle() == 0);
}
