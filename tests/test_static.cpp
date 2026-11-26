#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#include "config.h"
#include "fsutil.h"
#include "resolver.h"
#include "static_cache.h"
#include "static_handler.h"

using namespace ca;
namespace fs = std::filesystem;

namespace {

void write(const fs::path& p, std::string_view data) {
  fs::create_directories(p.parent_path());
  std::ofstream(p, std::ios::binary).write(data.data(), static_cast<std::streamsize>(data.size()));
}

// A throwaway document root:
//   index.html, a.txt (0123456789), dir/index.html, noindex/, .env,
//   .well-known/acme.txt, app.php, cgi-bin/env, big.bin (300000 bytes)
struct Root {
  fs::path dir;
  Config config;
  Root() {
    std::random_device rd;
    dir = fs::temp_directory_path() / ("ca-test-" + std::to_string(rd()));
    write(dir / "index.html", "home");
    write(dir / "a.txt", "0123456789");
    write(dir / "dir" / "index.html", "dir index");
    fs::create_directories(dir / "noindex");
    write(dir / ".env", "SECRET=1");
    write(dir / ".well-known" / "acme.txt", "token");
    write(dir / "app.php", "<?php echo 1;");
    write(dir / "cgi-bin" / "env", "#!/bin/sh");
    std::string big(300000, '\0');
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + i % 26);
    write(dir / "big.bin", big);
    config.root = *real_path(dir);
    config.scripts.push_back({ScriptMapping::Kind::Cgi, ".php", "php-cgi", {}});
    config.cgi_dirs.push_back("/cgi-bin/");
  }
  ~Root() {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  Resolution resolve(std::string_view path, std::string_view query = "") const {
    return ca::resolve(config, path, path, query);
  }
  StaticResponse get(std::string_view path, std::vector<std::pair<std::string, std::string>> headers = {},
                     std::string method = "GET") const {
    Request r;
    r.method = std::move(method);
    r.path = std::string(path);
    r.raw_path = r.path;
    r.target = r.path;
    for (auto& [n, v] : headers) r.headers.add(n, v);
    return plan_static(config, r, resolve(path));
  }
};

using Kind = Resolution::Kind;

// An Exchange that accepts at most `credit` bytes per send_body call.
class FakeExchange : public Exchange {
 public:
  explicit FakeExchange(size_t credit) : credit_(credit) { request_.method = "GET"; }
  Result<size_t> read_body(MutBytes) override { return size_t{0}; }
  bool body_complete() const override { return true; }
  Status send_head(int status, const Headers& headers, bool end) override {
    status_ = status;
    head = headers;
    ended = end;
    return {};
  }
  Result<size_t> send_body(Bytes data, bool end) override {
    const size_t n = std::min(data.size(), credit_);
    body.insert(body.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(n));
    body_bytes_ += n;
    if (end && n == data.size()) ended = true;
    return n;
  }
  void abort() override { aborted = true; }
  bool cancelled() const override { return false; }
  void wake() override {}

  Headers head;
  std::vector<uint8_t> body;
  bool ended = false;
  bool aborted = false;

 private:
  size_t credit_;
};

}  // namespace

TEST_CASE("Resolver maps files, directories and the index", "[static]") {
  Root root;
  CHECK(root.resolve("/a.txt").kind == Kind::File);
  CHECK(root.resolve("/").kind == Kind::File);
  CHECK(root.resolve("/").file.filename() == "index.html");
  auto redirect = root.resolve("/dir", "x=1");
  CHECK(redirect.kind == Kind::Redirect);
  CHECK(redirect.location == "/dir/?x=1");
  CHECK(root.resolve("/dir/").file.filename() == "index.html");
  CHECK(root.resolve("/noindex/").kind == Kind::Forbidden);  // no listing
  CHECK(root.resolve("/missing").kind == Kind::NotFound);
  CHECK(root.resolve("/a.txt/extra").kind == Kind::NotFound);
  CHECK(root.resolve("//a.txt").kind == Kind::File);
}

TEST_CASE("Resolver refuses traversal, hidden files and aliases", "[static]") {
  Root root;
  CHECK(root.resolve("/../a.txt").kind == Kind::Forbidden);
  CHECK(root.resolve("/dir/../../a.txt").kind == Kind::Forbidden);
  CHECK(root.resolve("/.env").kind == Kind::Forbidden);
  CHECK(root.resolve("/dir/.git/config").kind == Kind::Forbidden);
  CHECK(root.resolve("/.well-known/acme.txt").kind == Kind::File);
  CHECK(root.resolve("/a\xff.txt").kind == Kind::NotFound);  // not UTF-8
#ifdef _WIN32
  // Windows would open app.php for each of these, bypassing the .php mapping.
  CHECK(root.resolve("/app.php::$DATA").kind == Kind::Forbidden);
  CHECK(root.resolve("/app.php.").kind == Kind::NotFound);
  CHECK(root.resolve("/app.php ").kind == Kind::NotFound);
  CHECK(root.resolve("/dir\\..\\..\\a.txt").kind == Kind::Forbidden);
  CHECK(root.resolve("/NUL").kind == Kind::NotFound);
  CHECK(root.resolve("/con.txt").kind == Kind::NotFound);
#endif
}

TEST_CASE("Resolver refuses symlinks that leave the root", "[static]") {
  Root root;
  const fs::path outside = root.dir.parent_path() / (root.dir.filename().string() + "-outside");
  write(outside / "secret.txt", "secret");
  std::error_code ec;
  fs::create_directory_symlink(outside, root.dir / "link", ec);
#ifdef _WIN32
  if (ec) {
    // A junction needs no privilege and escapes the same way.
    const std::string cmd = "mklink /J \"" + (root.dir / "link").string() + "\" \"" + outside.string() + "\" >nul";
    if (std::system(cmd.c_str()) == 0) ec.clear();
  }
#endif
  if (ec) {
    SKIP("cannot create symlinks here: " << ec.message());
  }
  CHECK(root.resolve("/link/secret.txt").kind == Kind::Forbidden);
  fs::remove_all(outside, ec);
}

#ifndef _WIN32
TEST_CASE("Resolver follows symlinks inside the root by their target", "[static]") {
  // The Linux fast path (openat2 without symlinks) hands any path with a
  // symlink to the realpath check, so the target's name still decides.
  Root root;
  fs::create_symlink("a.txt", root.dir / "alias.txt");
  fs::create_symlink("app.php", root.dir / "source.txt");
  fs::create_directory_symlink("dir", root.dir / "dirlink");
  auto alias = root.resolve("/alias.txt");
  CHECK(alias.kind == Kind::File);
  CHECK(alias.file.filename() == "a.txt");
  CHECK(alias.info.size == 10);
  root.config.scripts.clear();
  CHECK(root.resolve("/source.txt").kind == Kind::Forbidden);  // PHP source behind another name
  CHECK(root.resolve("/dirlink/").kind == Kind::File);
  // The fast path keeps the file open for the handler.
  auto direct = root.resolve("/a.txt");
  REQUIRE(direct.kind == Kind::File);
  REQUIRE(direct.handle);
  char buf[16] = {};
  CHECK(direct.handle->read_at(2, buf, sizeof(buf)) == 8);
  CHECK(std::string(buf, 8) == "23456789");
}
#endif

TEST_CASE("Resolver finds scripts and PATH_INFO; scripts are never static", "[static]") {
  Root root;
  auto php = root.resolve("/app.php/extra/path");
  REQUIRE(php.kind == Kind::Script);
  CHECK(php.script_name == "/app.php");
  CHECK(php.path_info == "/extra/path");
  REQUIRE(php.script);
  CHECK(php.script->program == "php-cgi");
#ifdef _WIN32
  // Case-insensitive file system: another spelling is the same script.
  CHECK(root.resolve("/APP.PHP").kind == Kind::Script);
#endif
  auto cgi = root.resolve("/cgi-bin/env");
  REQUIRE(cgi.kind == Kind::Script);
  CHECK(cgi.script == nullptr);  // run the program itself
  // A script reached through the static handler is an error, not its source.
  CHECK(root.get("/app.php").status == 500);
  // Without a PHP mapping, PHP sources are refused rather than served.
  root.config.scripts.clear();
  CHECK(root.resolve("/app.php").kind == Kind::Forbidden);
#ifdef _WIN32
  CHECK(root.resolve("/APP.Php").kind == Kind::Forbidden);
#endif
  write(root.dir / "php" / "index.php", "<?php");
  root.config.directory_index = {"index.php"};
  CHECK(root.resolve("/php/").kind == Kind::Forbidden);
}

TEST_CASE("Static responses carry validators and content metadata", "[static]") {
  Root root;
  auto r = root.get("/a.txt");
  CHECK(r.status == 200);
  CHECK(r.length == 10);
  CHECK(r.headers.get("content-type") == "text/plain; charset=UTF-8");
  CHECK(r.headers.get("content-length") == "10");
  CHECK(r.headers.get("accept-ranges") == "bytes");
  REQUIRE(r.headers.get("etag"));
  CHECK(r.headers.get("etag")->front() == '"');
  CHECK(r.headers.contains("last-modified"));
  auto head = root.get("/a.txt", {}, "HEAD");
  CHECK(head.status == 200);
  CHECK_FALSE(head.send_body);
  CHECK(head.headers.get("content-length") == "10");
  auto post = root.get("/a.txt", {}, "POST");
  CHECK(post.status == 405);
  CHECK(post.headers.get("allow") == "GET, HEAD");
  CHECK(root.get("/.env").status == 403);
  CHECK(root.get("/missing").status == 404);
  auto moved = root.get("/dir");
  CHECK(moved.status == 301);
  CHECK(moved.headers.get("location") == "/dir/");
}

TEST_CASE("Static conditional requests follow RFC 9110 section 13.2.2", "[static]") {
  Root root;
  const auto base = root.get("/a.txt");
  const std::string etag(*base.headers.get("etag"));
  const std::string modified(*base.headers.get("last-modified"));
  CHECK(root.get("/a.txt", {{"if-none-match", etag}}).status == 304);
  CHECK(root.get("/a.txt", {{"if-none-match", "W/" + etag}}).status == 304);  // weak comparison
  CHECK(root.get("/a.txt", {{"if-none-match", "\"other\", " + etag}}).status == 304);
  CHECK(root.get("/a.txt", {{"if-none-match", "*"}}).status == 304);
  CHECK(root.get("/a.txt", {{"if-none-match", "\"other\""}}).status == 200);
  CHECK(root.get("/a.txt", {{"if-modified-since", modified}}).status == 304);
  CHECK(root.get("/a.txt", {{"if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT"}}).status == 200);
  // If-None-Match takes precedence over If-Modified-Since.
  CHECK(root.get("/a.txt", {{"if-none-match", "\"other\""}, {"if-modified-since", modified}}).status == 200);
  CHECK(root.get("/a.txt", {{"if-match", etag}}).status == 200);
  CHECK(root.get("/a.txt", {{"if-match", "W/" + etag}}).status == 412);  // strong comparison
  CHECK(root.get("/a.txt", {{"if-match", "\"other\""}}).status == 412);
  CHECK(root.get("/a.txt", {{"if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT"}}).status == 412);
  auto nm = root.get("/a.txt", {{"if-none-match", etag}});
  CHECK_FALSE(nm.send_body);
  CHECK(nm.headers.get("etag") == etag);
}

TEST_CASE("Static byte ranges follow RFC 9110 section 14", "[static]") {
  Root root;
  auto r = root.get("/a.txt", {{"range", "bytes=2-4"}});
  CHECK(r.status == 206);
  CHECK(r.offset == 2);
  CHECK(r.length == 3);
  CHECK(r.headers.get("content-range") == "bytes 2-4/10");
  CHECK(r.headers.get("content-length") == "3");
  auto open = root.get("/a.txt", {{"range", "bytes=7-"}});
  CHECK((open.offset == 7 && open.length == 3));
  auto suffix = root.get("/a.txt", {{"range", "bytes=-4"}});
  CHECK((suffix.offset == 6 && suffix.length == 4));
  auto clamp = root.get("/a.txt", {{"range", "bytes=5-100"}});
  CHECK(clamp.headers.get("content-range") == "bytes 5-9/10");
  auto bad = root.get("/a.txt", {{"range", "bytes=10-"}});
  CHECK(bad.status == 416);
  CHECK(bad.headers.get("content-range") == "bytes */10");
  CHECK(root.get("/a.txt", {{"range", "bytes=0-1,4-5"}}).status == 200);  // several ranges: ignored
  CHECK(root.get("/a.txt", {{"range", "items=0-1"}}).status == 200);
  CHECK(root.get("/a.txt", {{"range", "bytes=5-2"}}).status == 200);
  CHECK(root.get("/a.txt", {{"range", "bytes=0-1"}}, "HEAD").status == 200);  // ranges only for GET
  const std::string etag(*root.get("/a.txt").headers.get("etag"));
  CHECK(root.get("/a.txt", {{"range", "bytes=0-1"}, {"if-range", etag}}).status == 206);
  CHECK(root.get("/a.txt", {{"range", "bytes=0-1"}, {"if-range", "\"old\""}}).status == 200);
}

TEST_CASE("SPA fallback serves the shell for extensionless misses only", "[static]") {
  Root root;
  root.config.spa_fallback = "/index.html";
  auto app = root.get("/app/route");
  CHECK(app.status == 200);
  CHECK(app.file.filename() == "index.html");
  CHECK(root.get("/missing.js").status == 404);
}

TEST_CASE("StaticHandler streams a file within the transport's credit", "[static]") {
  Root root;
  Request r;
  FakeExchange ex(7000);
  ex.request().method = "GET";
  ex.request().path = "/big.bin";
  StaticHandler h(root.config, ex, root.resolve("/big.bin"));
  int resumes = 0;
  while (!h.resume()) {
    ++resumes;
    REQUIRE(resumes < 1000);
  }
  CHECK(ex.status() == 200);
  CHECK(ex.ended);
  CHECK_FALSE(ex.aborted);
  REQUIRE(ex.body.size() == 300000);
  bool same = true;
  for (size_t i = 0; i < ex.body.size(); ++i) same = same && ex.body[i] == static_cast<uint8_t>('a' + i % 26);
  CHECK(same);
  CHECK(resumes > 40);  // it waited for credit rather than buffering the file

  // A range is served from the right offset.
  FakeExchange part(1 << 20);
  part.request().method = "GET";
  part.request().path = "/big.bin";
  part.request().headers.add("range", "bytes=100-199");
  StaticHandler hp(root.config, part, root.resolve("/big.bin"));
  REQUIRE(hp.resume());
  CHECK(part.status() == 206);
  REQUIRE(part.body.size() == 100);
  CHECK(part.body[0] == static_cast<uint8_t>('a' + 100 % 26));
}

namespace {

// Serves `res` through a StaticHandler; returns the exchange.
std::unique_ptr<FakeExchange> serve(const Root& root, std::string_view path, Resolution res,
                                    std::vector<std::pair<std::string, std::string>> headers = {}) {
  auto ex = std::make_unique<FakeExchange>(5000);
  ex->request().method = "GET";
  ex->request().path = std::string(path);
  for (auto& [n, v] : headers) ex->request().headers.add(n, v);
  StaticHandler h(root.config, *ex, std::move(res));
  for (int i = 0; !h.resume(); ++i) REQUIRE(i < 1000);
  return ex;
}

std::string text(const std::vector<uint8_t>& b) { return std::string(b.begin(), b.end()); }

}  // namespace

TEST_CASE("Static cache hits are served from memory exactly as from disk", "[static][cache]") {
  Root root;
  StaticCache cache(1 << 20);
  const cq::Instant t0{};
  CHECK_FALSE(cache.lookup("/big.bin", t0));
  Resolution res = root.resolve("/big.bin");
  cache.store("/big.bin", res, t0);
  REQUIRE(res.content);
  CHECK(res.content->size() == 300000);
  auto hit = cache.lookup("/big.bin", t0 + std::chrono::milliseconds(500));
  REQUIRE(hit);
  CHECK(cache.hits() == 1);

  auto disk = serve(root, "/big.bin", root.resolve("/big.bin"));
  auto mem = serve(root, "/big.bin", *hit);
  CHECK(mem->status() == 200);
  CHECK(mem->ended);
  CHECK(mem->body == disk->body);
  for (const char* h : {"etag", "last-modified", "content-type", "content-length", "accept-ranges"}) {
    CHECK(mem->head.get(h) == disk->head.get(h));
  }
  // Ranges and conditionals work from memory too.
  auto part = serve(root, "/big.bin", *hit, {{"range", "bytes=100-199"}});
  CHECK(part->status() == 206);
  REQUIRE(part->body.size() == 100);
  CHECK(part->body[0] == static_cast<uint8_t>('a' + 100 % 26));
  auto nm = serve(root, "/big.bin", *hit, {{"if-none-match", std::string(*disk->head.get("etag"))}});
  CHECK(nm->status() == 304);
  CHECK(nm->body.empty());
}

TEST_CASE("Static cache entries are trusted for the ttl, then checked against the file", "[static][cache]") {
  Root root;
  StaticCache cache(1 << 20, StaticCache::kDefaultBudget, std::chrono::seconds(1));
  const cq::Instant t0{};
  Resolution res = root.resolve("/a.txt");
  cache.store("/a.txt", res, t0);
  const auto first = res.content;
  REQUIRE(first);

  // Unchanged after the ttl: the same bytes are kept, without reading again.
  CHECK_FALSE(cache.lookup("/a.txt", t0 + std::chrono::seconds(2)));
  Resolution again = root.resolve("/a.txt");
  cache.store("/a.txt", again, t0 + std::chrono::seconds(2));
  CHECK(again.content == first);

  // Changed: within the ttl the old bytes are still served (as dart-apache
  // and nginx do), after it the new ones.
  write(root.dir / "a.txt", "changed, and longer");
  auto stale = cache.lookup("/a.txt", t0 + std::chrono::milliseconds(2500));
  REQUIRE(stale);
  CHECK(*stale->content == "0123456789");
  CHECK_FALSE(cache.lookup("/a.txt", t0 + std::chrono::seconds(4)));
  Resolution fresh = root.resolve("/a.txt");
  cache.store("/a.txt", fresh, t0 + std::chrono::seconds(4));
  REQUIRE(fresh.content);
  CHECK(*fresh.content == "changed, and longer");
  CHECK(text(serve(root, "/a.txt", *cache.lookup("/a.txt", t0 + std::chrono::seconds(4)))->body) ==
        "changed, and longer");

  // Deleted: the next resolution is NotFound and the entry goes.
  fs::remove(root.dir / "a.txt");
  Resolution gone = root.resolve("/a.txt");
  CHECK(gone.kind == Kind::NotFound);
  cache.store("/a.txt", gone, t0 + std::chrono::seconds(6));
  CHECK(cache.entries() == 0);
  CHECK(cache.bytes() == 0);
}

TEST_CASE("Static cache holds only files that fit, within its budget", "[static][cache]") {
  Root root;
  const cq::Instant t0{};
  StaticCache small(1000);
  Resolution big = root.resolve("/big.bin");
  small.store("/big.bin", big, t0);
  CHECK_FALSE(big.content);
  CHECK(small.entries() == 0);
  Resolution dir = root.resolve("/dir/");
  CHECK(dir.kind == Kind::File);  // the index
  small.store("/dir/", dir, t0);
  CHECK(small.entries() == 1);

  // 20 bytes: a.txt (10) and index.html (4) fit; dir/index.html (9) evicts
  // the least recently used.
  StaticCache tight(1000, 20);
  for (const char* p : {"/a.txt", "/"}) {
    Resolution r = root.resolve(p);
    tight.store(p, r, t0);
  }
  CHECK(tight.entries() == 2);
  CHECK(tight.lookup("/a.txt", t0));  // now the most recently used
  Resolution d = root.resolve("/dir/");
  tight.store("/dir/", d, t0);
  CHECK(tight.bytes() == 19);
  CHECK(tight.lookup("/a.txt", t0));
  CHECK_FALSE(tight.lookup("/", t0));
  CHECK(tight.lookup("/dir/", t0));
}