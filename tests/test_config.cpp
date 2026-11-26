#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "config.h"

using namespace ca;
namespace fs = std::filesystem;

namespace {

std::expected<Config, std::string> parse(std::vector<std::string> args) {
  std::vector<std::string_view> views(args.begin(), args.end());
  return parse_args(views, fs::temp_directory_path());
}

}  // namespace

TEST_CASE("Config defaults match dart-apache", "[config]") {
  auto c = parse({});
  REQUIRE(c);
  CHECK(c->address == "127.0.0.1");
  CHECK(c->port == 8080);
  CHECK(c->h1);
  CHECK_FALSE(c->h1_tls);
  CHECK_FALSE(c->h3);
  CHECK(c->directory_index == std::vector<std::string>{"index.html"});
  CHECK(c->access_log);
  CHECK_FALSE(c->alt_svc());
}

TEST_CASE("Config --http3 adds HTTPS/1.1 and Alt-Svc on the same port", "[config]") {
  auto c = parse({"--http3", "--dev", "--port=8443"});
  REQUIRE(c);
  CHECK(c->h3);
  CHECK(c->h1);
  CHECK(c->h1_tls);
  CHECK(c->alt_svc() == "h3=\":8443\"; ma=86400");
  auto only = parse({"--h3-only", "--dev"});
  REQUIRE(only);
  CHECK(only->h3);
  CHECK_FALSE(only->h1);
  auto adv = parse({"--http3", "--dev", "--advertise-h3=443", "--alt-svc-max-age=60"});
  REQUIRE(adv);
  CHECK(adv->alt_svc() == "h3=\":443\"; ma=60");
}

TEST_CASE("Config requires a certificate for TLS unless --dev", "[config]") {
  CHECK_FALSE(parse({"--http3"}));
  CHECK_FALSE(parse({"--https", "--tls-cert=a.pem"}));
  CHECK(parse({"--https", "--tls-cert=a.pem", "--tls-key=k.pem"}));
}

TEST_CASE("Config rejects unknown and unsupported options", "[config]") {
  auto unknown = parse({"--bogus=1"});
  REQUIRE_FALSE(unknown);
  CHECK(unknown.error().find("unknown option") != std::string::npos);
  auto wt = parse({"--wt-path=/wt"});
  REQUIRE_FALSE(wt);
  CHECK(wt.error().find("not supported") != std::string::npos);
  CHECK_FALSE(parse({"--port"}));  // needs a value
  CHECK_FALSE(parse({"--port=0"}));
  CHECK_FALSE(parse({"--port=70000"}));
  CHECK_FALSE(parse({"stray"}));
  CHECK_FALSE(parse({"--workers=65"}));
  CHECK_FALSE(parse({"--workers=two"}));
  CHECK(parse({"--workers=4"})->workers == 4);
  CHECK(parse({"--workers=1"})->workers == 1);
  CHECK(parse({"--workers=auto"})->workers >= 1);
  CHECK(parse({})->workers == parse({"--workers=0"})->workers);
  CHECK(parse({"--reload=1234"})->reload_pid == 1234ul);
  CHECK_FALSE(parse({"--reload=abc"}));
  CHECK_FALSE(parse({"--reload=0"}));
  CHECK_FALSE(parse({})->reload_pid);
  CHECK_FALSE(parse({})->static_cache);
  auto sc = parse({"--static-cache", "--static-cache-max-bytes=5000"});
  REQUIRE(sc);
  CHECK(sc->static_cache);
  CHECK(sc->static_cache_max_bytes == 5000);
  CHECK(parse({})->static_cache_max_bytes == 1024 * 1024);  // dart-apache's default
  CHECK_FALSE(parse({"--cache"}));  // the response micro-cache is not implemented
  CHECK_FALSE(parse({"--root=" + (fs::temp_directory_path() / "cpp-apache-no-such-dir").string()}));
}

TEST_CASE("Config parses proxy routes, longest prefix first", "[config]") {
  auto c = parse({"--proxy=/api=http://127.0.0.1:9000,http://[::1]:9001", "--proxy=/api/v2=http://backend:80"});
  REQUIRE(c);
  REQUIRE(c->proxy_routes.size() == 2);
  CHECK(c->proxy_routes[0].prefix == "/api/v2");
  REQUIRE(c->proxy_routes[1].upstreams.size() == 2);
  CHECK(c->proxy_routes[1].upstreams[1].host == "::1");
  CHECK(c->proxy_routes[1].upstreams[1].port == 9001);
  CHECK_FALSE(parse({"--proxy=/api=https://x:1"}));
  CHECK_FALSE(parse({"--proxy=api=http://x:1"}));
  CHECK_FALSE(parse({"--proxy=/api=http://x:1/path"}));
  CHECK_FALSE(parse({"--proxy=/api="}));
}

TEST_CASE("Config maps scripts to CGI and FastCGI", "[config]") {
  auto c = parse({"--php-fpm=127.0.0.1:9000", "--cgi=.py=python", "--cgi=.CGI=", "--cgi-dir=/cgi-bin",
                  "--front-controller=/index.php"});
  REQUIRE(c);
  REQUIRE(c->scripts.size() == 3);
  const ScriptMapping* php = c->script_for("Index.PHP");
  REQUIRE(php);
  CHECK(php->kind == ScriptMapping::Kind::FastCgi);
  CHECK(php->fastcgi.port == 9000);
  REQUIRE(c->script_for("a.cgi"));
  CHECK(c->script_for("a.cgi")->program.empty());
  CHECK(c->script_for("x.py")->program == "python");
  CHECK_FALSE(c->script_for("x.html"));
  CHECK(c->in_cgi_dir("/cgi-bin/env"));
  CHECK_FALSE(c->in_cgi_dir("/cgi-bin/"));
  // PHP can run, so index.php comes first, as in dart-apache.
  CHECK(c->directory_index == std::vector<std::string>{"index.php", "index.html"});
  CHECK(c->front_controller == "/index.php");

  CHECK_FALSE(parse({"--php-cgi=php-cgi", "--php-fpm=127.0.0.1:9000"}));  // two .php handlers
  CHECK_FALSE(parse({"--front-controller=/index.php"}));                  // no .php mapping
  CHECK_FALSE(parse({"--fastcgi=.php=nohost"}));
  CHECK_FALSE(parse({"--cgi=py=python"}));
}
