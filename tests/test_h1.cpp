#include <catch2/catch_test_macros.hpp>

#include <string>

#include "h1_parser.h"

using namespace ca;
using Status = H1ParseResult::Status;

namespace {

H1ParseResult parse(std::string_view s) { return parse_request_head(s); }
int error_of(std::string_view s) {
  auto r = parse(s);
  return r.status == Status::Error ? r.error : 0;
}

}  // namespace

TEST_CASE("HTTP/1.1 request heads parse into method, target and fields", "[h1]") {
  auto r = parse("GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nX-Two: a\r\nx-two:  b \r\n\r\nNEXT");
  REQUIRE(r.status == Status::Done);
  CHECK(r.consumed == std::string_view("GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nX-Two: a\r\nx-two:  b \r\n\r\n").size());
  CHECK(r.head.method == "GET");
  CHECK(r.head.target == "/a?b=1");
  CHECK(r.head.authority == "example.com");
  CHECK(r.head.minor == 1);
  CHECK(r.head.headers.get_all("x-two") == std::vector<std::string_view>{"a", "b"});
  CHECK(r.head.keep_alive);
  CHECK_FALSE(r.head.content_length);
  CHECK_FALSE(r.head.chunked);
}

TEST_CASE("HTTP/1.1 heads wait for the empty line and tolerate leading CRLF", "[h1]") {
  CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n").status == Status::Incomplete);
  CHECK(parse("GET / HTTP/1.1\r\nHost: a\r\n\r").status == Status::Incomplete);
  CHECK(parse("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n").status == Status::Done);
  CHECK(parse("GET / HTTP/1.1\nHost: a\n\n").status == Status::Done);  // bare LF line endings
}

TEST_CASE("HTTP/1.1 heads reject smuggling-prone framing", "[h1]") {
  // RFC 9112 section 6.3 and section 11.2.
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n") == 400);
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n") == 400);
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 6\r\n\r\n") == 400);
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n") == 400);
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n") == 0);
  auto same = parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n");
  CHECK(same.head.content_length == 5u);  // identical values are one length
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n") == 501);
  CHECK(error_of("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n") == 501);
  CHECK(error_of("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n") == 400);
  CHECK(parse("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n").head.chunked);
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n") == 400);      // obs-fold
  CHECK(error_of("GET / HTTP/1.1\r\nHost : a\r\n\r\n") == 400);                 // space before colon
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n") == 400);               // bare CR
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\r\nX: \x01\r\n\r\n") == 400);       // control byte
  CHECK(error_of("GET / HTTP/1.1\r\n\r\n") == 400);                             // no Host
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n") == 400);       // two Hosts
  CHECK(error_of("GET / HTTP/1.0\r\n\r\n") == 0);                               // 1.0 needs none
}

TEST_CASE("HTTP/1.1 request lines are validated", "[h1]") {
  CHECK(error_of("GET  / HTTP/1.1\r\nHost: a\r\n\r\n") == 400);
  CHECK(error_of("GET / HTTP/1.1 x\r\nHost: a\r\n\r\n") == 400);
  CHECK(error_of("G(T / HTTP/1.1\r\nHost: a\r\n\r\n") == 400);
  CHECK(error_of("GET / HTTP/2.0\r\nHost: a\r\n\r\n") == 505);
  CHECK(error_of("GET / HTTX/1.1\r\nHost: a\r\n\r\n") == 400);
  CHECK(error_of("GET relative HTTP/1.1\r\nHost: a\r\n\r\n") == 400);
  CHECK(error_of(("GET /" + std::string(9000, 'a') + " HTTP/1.1\r\nHost: a\r\n\r\n")) == 414);
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\r\nExpect: something\r\n\r\n") == 417);
  std::string many = "GET / HTTP/1.1\r\nHost: a\r\n";
  for (int i = 0; i < 120; ++i) many += "X-" + std::to_string(i) + ": v\r\n";
  CHECK(error_of(many + "\r\n") == 431);
  CHECK(error_of("GET / HTTP/1.1\r\nHost: a\r\nX: " + std::string(70000, 'v') + "\r\n\r\n") == 431);
  auto abs = parse("GET http://example.com:8080/p?q HTTP/1.1\r\nHost: other\r\n\r\n");
  REQUIRE(abs.status == Status::Done);
  CHECK(abs.head.target == "/p?q");
  CHECK(abs.head.authority == "example.com:8080");  // absolute-form wins over Host
}

TEST_CASE("HTTP/1.x persistence follows Connection and the version", "[h1]") {
  CHECK_FALSE(parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").head.keep_alive);
  CHECK_FALSE(parse("GET / HTTP/1.0\r\n\r\n").head.keep_alive);
  CHECK(parse("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n").head.keep_alive);
  CHECK(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n").head.expect_continue);
}

TEST_CASE("Chunked bodies decode incrementally with extensions and trailers", "[h1]") {
  const std::string body = "4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\nNEXT";
  // Fed one byte at a time.
  ChunkedDecoder d;
  std::string out;
  size_t pos = 0;
  ChunkedDecoder::Status st = ChunkedDecoder::Status::More;
  while (st == ChunkedDecoder::Status::More && pos < body.size()) {
    size_t consumed = 0;
    st = d.decode(std::string_view(body).substr(pos, 1), out, 1 << 20, consumed);
    pos += consumed;
  }
  CHECK(st == ChunkedDecoder::Status::Done);
  CHECK(out == "Wikipedia in\r\n\r\nchunks.");
  CHECK(body.substr(pos) == "NEXT");

  // Output limited per call.
  ChunkedDecoder d2;
  std::string out2;
  size_t consumed = 0;
  CHECK(d2.decode("a\r\n0123456789\r\n0\r\n\r\n", out2, 4, consumed) == ChunkedDecoder::Status::More);
  CHECK(out2 == "0123");

  auto bad = [](std::string_view s) {
    ChunkedDecoder dd;
    std::string o;
    size_t c = 0;
    return dd.decode(s, o, 1 << 20, c) == ChunkedDecoder::Status::Error;
  };
  CHECK(bad("x\r\n"));
  CHECK(bad("4\r\nWikiX\r\n"));
  CHECK(bad("4\nWiki\r\n"));
  CHECK(bad("10000000000000000\r\n"));  // over 2^60
  CHECK(bad("4;a\nb\r\nWiki\r\n"));
}
