#include <catch2/catch_test_macros.hpp>

#include <chrono>

#include "http.h"
#include "log.h"
#include "mime.h"
#include "pem.h"

using namespace ca;

TEST_CASE("Headers keep duplicates and compare names case-insensitively", "[http]") {
  Headers h;
  h.add("Set-Cookie", "a=1");
  h.add("set-cookie", "b=2");
  h.add("Content-Type", "text/plain");
  CHECK(h.get("SET-COOKIE") == "a=1");
  CHECK(h.get_all("set-cookie").size() == 2);
  CHECK(h.begin()->first == "set-cookie");  // stored lower-case
  h.set("content-type", "text/html");
  CHECK(h.get_all("content-type").size() == 1);
  CHECK(h.get("content-type") == "text/html");
  h.remove("Set-Cookie");
  CHECK_FALSE(h.contains("set-cookie"));
}

TEST_CASE("Request targets are split and percent-decoded", "[http]") {
  auto t = parse_target("/a%20b/c%2Fd?x=1&y=%20#frag");
  REQUIRE(t);
  CHECK(t->path == "/a b/c/d");
  CHECK(t->raw_path == "/a%20b/c%2Fd");
  CHECK(t->query == "x=1&y=%20");
  CHECK_FALSE(parse_target("http://example.com/"));
  CHECK_FALSE(parse_target("/%00"));
  CHECK_FALSE(parse_target("/%zz"));
  CHECK_FALSE(parse_target("/%4"));
  CHECK(parse_target("/")->path == "/");
}

TEST_CASE("HTTP dates follow RFC 9110 section 5.6.7", "[http]") {
  // The RFC's example instant, in all three accepted formats.
  const SysTime t{std::chrono::seconds(784111777)};
  CHECK(http_date(t) == "Sun, 06 Nov 1994 08:49:37 GMT");
  CHECK(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT") == t);
  CHECK(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT") == t);
  CHECK(parse_http_date("Sun Nov  6 08:49:37 1994") == t);
  CHECK(http_date(SysTime{}) == "Thu, 01 Jan 1970 00:00:00 GMT");
  CHECK(http_date(SysTime{std::chrono::seconds(951782400)}) == "Tue, 29 Feb 2000 00:00:00 GMT");
  CHECK_FALSE(parse_http_date("yesterday"));
  CHECK_FALSE(parse_http_date("Sun, 06 Nov 1994 25:49:37 GMT"));
  CHECK_FALSE(parse_http_date("Sun, 06 Foo 1994 08:49:37 GMT"));
}

TEST_CASE("MIME types come from the dart-apache table", "[http]") {
  CHECK(mime_type_for("index.HTML") == "text/html; charset=UTF-8");
  CHECK(mime_type_for("a/b.c/app.wasm") == "application/wasm");
  CHECK(mime_type_for("a.b/noext") == "application/octet-stream");
  CHECK(mime_type_for("archive.tar.gz") == "application/gzip");
}

TEST_CASE("PEM blocks decode, and encrypted keys are refused", "[http]") {
  auto b = parse_pem("junk\n-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n"
                     "-----BEGIN PRIVATE KEY-----\n/w==\n-----END PRIVATE KEY-----\n");
  REQUIRE(b);
  REQUIRE(b->size() == 2);
  CHECK((*b)[0].label == "CERTIFICATE");
  CHECK((*b)[0].der == std::vector<uint8_t>{0, 1, 2, 3});
  CHECK((*b)[1].der == std::vector<uint8_t>{0xff});
  CHECK_FALSE(parse_pem("-----BEGIN X-----\nAA!A\n-----END X-----"));
  CHECK_FALSE(parse_pem("-----BEGIN X-----\nAAAA"));
  CHECK_FALSE(
      parse_pem("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----"));
}

TEST_CASE("Access log lines use the Combined Log Format and escape quotes", "[http]") {
  Request r;
  r.method = "GET";
  r.target = "/a\"b";
  r.protocol = "HTTP/3";
  r.peer = "192.0.2.1";
  r.headers.add("user-agent", "curl/8\x01");
  const AccessEntry e{&r, 200, 1234, SysTime{std::chrono::seconds(784111777)}};
  CHECK(format_access(e) ==
        "192.0.2.1 - - [06/Nov/1994:08:49:37 +0000] \"GET /a\\\"b HTTP/3\" 200 1234 \"-\" \"curl/8\\x01\"");
}
