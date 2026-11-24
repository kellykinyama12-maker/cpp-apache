#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "cgi.h"
#include "fastcgi.h"
#include "fsutil.h"
#include "net.h"
#include "reactor.h"
#include "resolver.h"
#include "script_handler.h"
#include "upstream.h"

using namespace ca;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {

const net::Init winsock;

std::string env_value(const Environment& env, std::string_view name) {
  for (const auto& [k, v] : env) {
    if (k == name) return v;
  }
  return "<unset>";
}

Request request(std::string method, std::string path, std::string query = "") {
  Request r;
  r.method = std::move(method);
  r.path = r.raw_path = path;
  r.query = query;
  r.target = query.empty() ? path : path + "?" + query;
  r.authority = "example.com";
  r.scheme = "https";
  r.protocol = "HTTP/3";
  r.peer = "192.0.2.1";
  r.peer_port = 5555;
  return r;
}

// The client side of a script run.
class ScriptExchange : public Exchange {
 public:
  explicit ScriptExchange(Request r, std::vector<std::string> request_body = {}, size_t credit = SIZE_MAX)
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
  bool bad_head = false;  // run_output: the head was missing or malformed

 private:
  std::vector<std::string> chunks_;
  size_t next_ = 0;
  size_t credit_;
};

// Feeds `output` to a CgiOutput in pieces and pumps it to completion.
ScriptExchange run_output(std::string_view output, std::string method = "GET", size_t piece = 7) {
  ScriptExchange ex(request(method, "/x"));
  CgiOutput out(ex, "test");
  for (size_t i = 0; i < output.size(); i += piece) {
    out.append(output.substr(i, piece));
    out.pump();
  }
  out.finish();
  for (int i = 0; i < 10 && !out.done() && !out.bad_head(); ++i) out.pump();
  ex.bad_head = out.bad_head();
  return ex;
}

struct Loop {
  Config config;
  Reactor reactor;
  UpstreamPool pool{config};
  Services services{&reactor, &pool};

  bool run(Handler& h, ScriptExchange& ex, std::chrono::milliseconds limit = 15s,
           const std::function<void()>& each = {}) {
    const auto until = std::chrono::steady_clock::now() + limit;
    bool done = h.resume();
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
      done = h.resume();
    }
    (void)ex;
    return done;
  }
};

class TempRoot {
 public:
  TempRoot() {
    std::random_device rd;
    dir = fs::temp_directory_path() / ("ca-cgi-" + std::to_string(rd()));
    fs::create_directories(dir / "cgi-bin");
    dir = *real_path(dir);
  }
  ~TempRoot() {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  fs::path dir;
};

}  // namespace

TEST_CASE("CGI environment follows RFC 3875 and drops dangerous fields", "[cgi]") {
  Config c;
  c.root = fs::path("C:/site");
  c.port = 8443;
  Request r = request("POST", "/app.php/a/b", "x=1&y");
  r.headers.add("content-type", "application/x-www-form-urlencoded");
  r.headers.add("content-length", "5");
  r.headers.add("x-a", "1");
  r.headers.add("x-a", "2");
  r.headers.add("x_a", "spoofed");  // would collide with X-A
  r.headers.add("proxy", "http://evil:8080");  // httpoxy
  r.headers.add("cookie", "a=1");
  r.headers.add("cookie", "b=2");
  Resolution res;
  res.kind = Resolution::Kind::Script;
  res.file = c.root / "app.php";
  res.script_name = "/app.php";
  res.path_info = "/a/b";
  const Environment env = cgi_environment(c, r, res, 5);
  CHECK(env_value(env, "GATEWAY_INTERFACE") == "CGI/1.1");
  CHECK(env_value(env, "REQUEST_METHOD") == "POST");
  CHECK(env_value(env, "REQUEST_URI") == "/app.php/a/b?x=1&y");
  CHECK(env_value(env, "QUERY_STRING") == "x=1&y");
  CHECK(env_value(env, "SCRIPT_NAME") == "/app.php");
  CHECK(env_value(env, "PATH_INFO") == "/a/b");
  CHECK(env_value(env, "PATH_TRANSLATED") != "<unset>");
  CHECK(env_value(env, "SERVER_PORT") == "8443");
  CHECK(env_value(env, "SERVER_PROTOCOL") == "HTTP/3");
  CHECK(env_value(env, "REMOTE_ADDR") == "192.0.2.1");
  CHECK(env_value(env, "REMOTE_PORT") == "5555");
  CHECK(env_value(env, "HTTPS") == "on");
  CHECK(env_value(env, "REDIRECT_STATUS") == "200");
  CHECK(env_value(env, "CONTENT_LENGTH") == "5");
  CHECK(env_value(env, "CONTENT_TYPE") == "application/x-www-form-urlencoded");
  CHECK(env_value(env, "HTTP_X_A") == "1, 2");
  CHECK(env_value(env, "HTTP_COOKIE") == "a=1; b=2");
  CHECK(env_value(env, "HTTP_HOST") == "example.com");  // from :authority
  CHECK(env_value(env, "HTTP_PROXY") == "<unset>");
  CHECK(env_value(env, "HTTP_CONTENT_TYPE") == "<unset>");
  CHECK(env_value(env, "HTTP_CONTENT_LENGTH") == "<unset>");
  size_t x_a = 0;
  for (const auto& [k, v] : env) x_a += k == "HTTP_X_A";
  CHECK(x_a == 1);

  const Environment get = cgi_environment(c, request("GET", "/i.php"), res, 0);
  CHECK(env_value(get, "CONTENT_LENGTH") == "<unset>");
  CHECK(env_value(get, "HTTPS") == "on");
}

TEST_CASE("CGI response heads are parsed strictly", "[cgi]") {
  auto ok = run_output("Status: 404 Not Here\r\nContent-Type: text/plain\r\nX-A: 1\r\nX-A: 2\r\n\r\nmissing");
  CHECK(ok.status() == 404);
  CHECK(ok.body == "missing");
  CHECK(ok.ended);
  CHECK(ok.head.get_all("x-a").size() == 2);
  CHECK_FALSE(ok.head.contains("status"));

  auto lf = run_output("Content-Type: text/plain\n\nbody");
  CHECK(lf.status() == 200);
  CHECK(lf.body == "body");
  auto text_mode = run_output("Content-Type: text/plain\r\r\nX-A: 1\r\r\n\r\r\nbody");
  CHECK(text_mode.head.get("content-type") == "text/plain");
  CHECK(text_mode.body == "body");

  auto redirect = run_output("Location: https://example.com/\n\n");
  CHECK(redirect.status() == 302);
  CHECK(redirect.head.get("location") == "https://example.com/");

  auto typed = run_output("X-A: 1\n\nhi");
  CHECK(typed.head.get("content-type") == "text/html; charset=UTF-8");

  auto hop = run_output("Connection: close\nTransfer-Encoding: chunked\nContent-Type: a/b\n\nx");
  CHECK_FALSE(hop.head.contains("connection"));
  CHECK_FALSE(hop.head.contains("transfer-encoding"));

  auto preamble = run_output("PHP Warning:  something\nContent-Type: text/plain\n\nok");
  CHECK(preamble.status() == 200);
  CHECK(preamble.body == "ok");

  auto head = run_output("Content-Type: text/plain\nContent-Length: 4\n\nbody", "HEAD");
  CHECK(head.status() == 200);
  CHECK(head.body.empty());
  CHECK(head.ended);
  CHECK(head.head.get("content-length") == "4");

  auto extra = run_output("Content-Length: 3\n\nabcdef");
  CHECK(extra.body == "abc");
  CHECK(extra.ended);
  auto shorter = run_output("Content-Length: 10\n\nabc");
  CHECK(shorter.body == "abc");
  CHECK(shorter.aborted);
  CHECK_FALSE(shorter.ended);

  for (const char* bad : {"", "no head at all", "\n\nbody", "Status: 99\n\n", "Status: abc\n\n", "Status: 2000\n\n",
                          "X-A: 1\nbroken line\n\n", "X-A: 1\x01\n\n", "Content-Length: 1x\n\n",
                          "Content-Length: 1\nContent-Length: 2\n\n"}) {
    INFO(bad);
    CHECK(run_output(bad).bad_head);
  }
}

TEST_CASE("FastCGI records and parameters round-trip", "[cgi][fastcgi]") {
  std::string out;
  fcgi::append_begin(out, 1, true);
  CHECK(out.size() == 16);
  CHECK(out[1] == fcgi::kBeginRequest);
  CHECK(out[10] == 1);  // FCGI_KEEP_CONN
  fcgi::Record r;
  REQUIRE(fcgi::parse_record(out, r) == 16u);
  CHECK(r.type == fcgi::kBeginRequest);
  CHECK(r.id == 1);
  CHECK(r.content.size() == 8);

  const std::string big(70000, 'x');
  std::string stream;
  fcgi::append_stream(stream, fcgi::kStdin, 1, big);
  size_t off = 0, total = 0, records = 0;
  while (off < stream.size()) {
    auto n = fcgi::parse_record(std::string_view(stream).substr(off), r);
    REQUIRE(n);
    REQUIRE(*n > 0);
    CHECK(*n % 8 == 0);
    total += r.content.size();
    off += *n;
    ++records;
  }
  CHECK(total == big.size());
  CHECK(records == 2);
  CHECK(fcgi::parse_record(std::string_view(stream).substr(0, 20), r) == 0u);
  std::string bad = stream;
  bad[0] = 2;
  CHECK_FALSE(fcgi::parse_record(bad, r));

  const std::string params = fcgi::encode_params({{"A", "1"}, {"LONG", std::string(300, 'v')}});
  CHECK(params.substr(0, 4) == std::string("\x01\x01" "A1", 4));
  CHECK(static_cast<unsigned char>(params[4]) == 4);
  CHECK(static_cast<unsigned char>(params[5]) == 0x80);  // 4-byte length
  CHECK(params.size() == 4 + 1 + 4 + 4 + 300);
}

namespace {

// A CGI directory with the test program in it.
struct CgiSite {
  CgiSite() {
    fs::path program = fs::path(CA_TEST_CGI);
    fs::copy_file(program, root.dir / "cgi-bin" / program.filename(), fs::copy_options::overwrite_existing);
    name = program.filename().string();
    loop.config.root = root.dir;
    loop.config.cgi_dirs.push_back("/cgi-bin/");
    loop.config.cgi_timeout_seconds = 2;
  }
  // Runs the program in `mode` and returns the exchange.
  std::unique_ptr<ScriptExchange> run(std::string mode, std::string method = "GET",
                                      std::vector<std::string> body = {}, std::vector<std::pair<std::string, std::string>> headers = {},
                                      const std::function<void(ScriptExchange&)>& each = {}) {
    Request r = request(std::move(method), "/cgi-bin/" + name + "/extra", mode);
    for (auto& [k, v] : headers) r.headers.add(k, v);
    auto ex = std::make_unique<ScriptExchange>(std::move(r), std::move(body));
    Resolution res = resolve(loop.config, ex->request().path, ex->request().raw_path, ex->request().query);
    REQUIRE(res.kind == Resolution::Kind::Script);
    auto h = make_cgi_handler(loop.config, loop.services, *ex, res);
    REQUIRE(loop.run(*h, *ex, 15s, [&] {
      if (each) each(*ex);
    }));
    h.reset();
    CHECK(loop.reactor.size() == 0);
    return ex;
  }
  TempRoot root;
  Loop loop;
  std::string name;
};

}  // namespace

TEST_CASE("CGI programs run with their environment, body and output", "[cgi][process]") {
  CgiSite site;
  auto echo = site.run("echo", "POST", {"hello ", "world"}, {{"content-length", "11"}, {"x-a", "1"},
                                                              {"proxy", "evil"}, {"content-type", "text/plain"}});
  CHECK(echo->status() == 200);
  CHECK(echo->head.get_all("x-multi").size() == 2);
  CHECK(echo->body.find("REQUEST_METHOD=POST\n") != std::string::npos);
  CHECK(echo->body.find("CONTENT_LENGTH=11\n") != std::string::npos);
  CHECK(echo->body.find("CONTENT_TYPE=text/plain\n") != std::string::npos);
  CHECK(echo->body.find("PATH_INFO=/extra\n") != std::string::npos);
  CHECK(echo->body.find("SCRIPT_NAME=/cgi-bin/" + site.name + "\n") != std::string::npos);
  CHECK(echo->body.find("HTTP_HOST=example.com\n") != std::string::npos);
  CHECK(echo->body.find("HTTP_X_A=1\n") != std::string::npos);
  CHECK(echo->body.find("HTTP_PROXY=-\n") != std::string::npos);
  CHECK(echo->body.find("body=hello world\n") != std::string::npos);

  // A body of unknown length is read first, so CONTENT_LENGTH is exact.
  auto chunked = site.run("echo", "POST", {"abc", "defg"}, {{"transfer-encoding", "chunked"}});
  CHECK(chunked->body.find("CONTENT_LENGTH=7\n") != std::string::npos);
  CHECK(chunked->body.find("body=abcdefg\n") != std::string::npos);

  auto big = site.run("big");
  CHECK(big->status() == 201);
  CHECK(big->body.size() == 1000000);
  CHECK(big->body[1000] == 'b');
  CHECK(big->ended);

  CHECK(site.run("stderr")->status() == 500);
  CHECK(site.run("redirect")->status() == 302);
  CHECK(site.run("preamble")->body == "ok");
  CHECK(site.run("nohead")->status() == 502);
  auto shorter = site.run("short");
  CHECK(shorter->aborted);

  // A body longer than declared never reaches the program.
  CHECK(site.run("echo", "POST", {"abcdef"}, {{"content-length", "3"}})->status() == 400);
}

TEST_CASE("CGI programs are killed on timeout and cancellation", "[cgi][process]") {
  CgiSite site;
  const auto t0 = std::chrono::steady_clock::now();
  CHECK(site.run("sleep")->status() == 504);
  CHECK(std::chrono::steady_clock::now() - t0 < 6s);

  site.loop.config.cgi_timeout_seconds = 30;
  const auto t1 = std::chrono::steady_clock::now();
  auto stream = site.run("stream", "GET", {}, {}, [](ScriptExchange& ex) {
    if (ex.body.size() > 20) ex.cancel = true;
  });
  CHECK(stream->status() == 200);
  CHECK(std::chrono::steady_clock::now() - t1 < 10s);
}

namespace {

// A scripted FastCGI responder on a thread.
class TestBackend {
 public:
  // `respond` gets the params and stdin of one request and returns the
  // records to send back.
  using Respond = std::function<std::string(const std::map<std::string, std::string>&, const std::string&)>;
  explicit TestBackend(Respond respond) : respond_(std::move(respond)) {
    auto s = net::listen_tcp("127.0.0.1", 0);
    REQUIRE(s);
    listener_ = std::move(*s);
    sockaddr_storage a{};
    net::socklen_type len = sizeof(a);
    getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&a), &len);
    port = net::address_port(a);
    thread_ = std::thread([this] { run(); });
  }
  ~TestBackend() {
    stop_ = true;
    thread_.join();
    for (auto& t : workers_) t.join();
  }
  uint16_t port = 0;
  std::atomic<int> accepts{0};
  std::atomic<int> requests{0};
  std::mutex mu;
  std::vector<std::map<std::string, std::string>> params;

 private:
  void run() {
    while (!stop_) {
      net::pollfd_t p{};
      p.fd = listener_.get();
      p.events = POLLIN;
      if (net::poll(&p, 1, 20) <= 0) continue;
      net::socket_t c = ::accept(listener_.get(), nullptr, nullptr);
      if (c == net::kInvalid) continue;
#ifdef _WIN32
      u_long off = 0;
      ioctlsocket(c, FIONBIO, &off);
#endif
      ++accepts;
      workers_.emplace_back([this, c] { serve(c); });
    }
  }
  void serve(net::socket_t c) {
    net::Socket owned(c);
    std::string buf;
    char b[65536];
    for (;;) {
      std::map<std::string, std::string> prm;
      std::string param_bytes, in;
      bool keep = false, stdin_done = false;
      while (!stdin_done) {
        fcgi::Record r;
        auto n = fcgi::parse_record(buf, r);
        if (!n) return;
        if (*n == 0) {
          const auto got = ::recv(c, b, sizeof(b), 0);
          if (got <= 0) return;
          buf.append(b, static_cast<size_t>(got));
          continue;
        }
        if (r.type == fcgi::kBeginRequest) keep = r.content[2] & 1;
        if (r.type == fcgi::kParams) param_bytes += r.content;
        if (r.type == fcgi::kStdin) {
          if (r.content.empty()) stdin_done = true;
          in += r.content;
        }
        buf.erase(0, *n);
      }
      for (size_t i = 0; i < param_bytes.size();) {
        auto len = [&]() -> size_t {
          const auto c0 = static_cast<unsigned char>(param_bytes[i]);
          if (c0 < 128) return i += 1, c0;
          size_t v = ((c0 & 0x7f) << 24) | (static_cast<unsigned char>(param_bytes[i + 1]) << 16) |
                     (static_cast<unsigned char>(param_bytes[i + 2]) << 8) |
                     static_cast<unsigned char>(param_bytes[i + 3]);
          i += 4;
          return v;
        };
        const size_t nl = len(), vl = len();
        prm[param_bytes.substr(i, nl)] = param_bytes.substr(i + nl, vl);
        i += nl + vl;
      }
      {
        std::lock_guard lock(mu);
        params.push_back(prm);
      }
      ++requests;
      const std::string reply = respond_(prm, in);
      if (::send(c, reply.data(), static_cast<int>(reply.size()), 0) <= 0) return;
      if (!keep || reply.empty()) return;
    }
  }

  Respond respond_;
  net::Socket listener_;
  std::thread thread_;
  std::vector<std::thread> workers_;
  std::atomic<bool> stop_{false};
};

std::string reply(std::string_view output, uint8_t protocol_status = 0) {
  std::string out;
  fcgi::append_stream(out, fcgi::kStdout, 1, output);
  fcgi::append_record(out, fcgi::kStdout, 1, {});
  const char end[8] = {0, 0, 0, 0, static_cast<char>(protocol_status), 0, 0, 0};
  fcgi::append_record(out, fcgi::kEndRequest, 1, std::string_view(end, 8));
  return out;
}

struct FcgiSite {
  explicit FcgiSite(uint16_t port, size_t pool) {
    loop.config.root = root.dir;
    loop.config.fastcgi_pool = pool;
    loop.config.scripts.push_back({ScriptMapping::Kind::FastCgi, ".php", {}, Upstream{"127.0.0.1", port, "fcgi"}});
    REQUIRE(loop.pool.resolve());
  }
  std::unique_ptr<Handler> handler(ScriptExchange& ex) {
    Resolution res;
    res.kind = Resolution::Kind::Script;
    res.file = root.dir / "app.php";
    res.script = &loop.config.scripts[0];
    res.script_name = "/app.php";
    return make_fastcgi_handler(loop.config, loop.services, ex, res);
  }
  TempRoot root;
  Loop loop;
};

}  // namespace

TEST_CASE("FastCGI requests carry params and stdin; pooled connections are reused", "[cgi][fastcgi]") {
  TestBackend backend([](const auto& prm, const std::string& in) {
    return reply("Content-Type: text/plain\r\n\r\n" + prm.at("REQUEST_METHOD") + " " + in);
  });
  FcgiSite site(backend.port, 1);
  for (int i = 0; i < 3; ++i) {
    ScriptExchange ex(request("POST", "/app.php"), {"abc", "def"});
    ex.request().headers.add("content-length", "6");
    auto h = site.handler(ex);
    REQUIRE(site.loop.run(*h, ex));
    CHECK(ex.status() == 200);
    CHECK(ex.body == "POST abcdef");
    CHECK(ex.ended);
  }
  CHECK(backend.accepts == 1);
  CHECK(site.loop.pool.idle() == 1);
  std::lock_guard lock(backend.mu);
  CHECK(backend.params[0].at("SCRIPT_FILENAME").ends_with("app.php"));
  CHECK(backend.params[0].at("CONTENT_LENGTH") == "6");
}

TEST_CASE("FastCGI waits at the pool limit and reports backend failures", "[cgi][fastcgi]") {
  std::atomic<bool> hold{true};
  TestBackend backend([&](const auto& prm, const std::string&) -> std::string {
    if (prm.at("QUERY_STRING") == "slow") {
      while (hold) std::this_thread::sleep_for(5ms);
    }
    if (prm.at("QUERY_STRING") == "busy") return reply("", 2);  // FCGI_OVERLOADED
    if (prm.at("QUERY_STRING") == "drop") return "";            // closes without a response
    return reply("Content-Type: text/plain\n\n" + prm.at("QUERY_STRING"));
  });
  FcgiSite site(backend.port, 1);
  ScriptExchange slow(request("GET", "/app.php", "slow"));
  ScriptExchange next(request("GET", "/app.php", "next"));
  auto h1 = site.handler(slow);
  auto h2 = site.handler(next);
  CHECK_FALSE(h1->resume());
  CHECK_FALSE(h2->resume());  // the only slot is taken: it waits
  CHECK(site.loop.pool.open(site.loop.config.scripts[0].fastcgi) == 1);
  hold = false;
  REQUIRE(site.loop.run(*h1, slow));
  REQUIRE(site.loop.run(*h2, next));
  CHECK(slow.body == "slow");
  CHECK(next.body == "next");
  CHECK(backend.accepts == 1);

  ScriptExchange busy(request("GET", "/app.php", "busy"));
  auto h3 = site.handler(busy);
  REQUIRE(site.loop.run(*h3, busy));
  CHECK(busy.status() == 503);
  h3.reset();
  ScriptExchange drop(request("GET", "/app.php", "drop"));
  auto h4 = site.handler(drop);
  REQUIRE(site.loop.run(*h4, drop));
  CHECK(drop.status() == 502);
  h1.reset();
  h2.reset();
  h4.reset();
  CHECK(site.loop.reactor.size() == 0);
}
