#pragma once

// Reverse proxy to HTTP/1.1 upstreams. Requests stream to the upstream and
// responses stream back, each direction through a bounded buffer that
// pauses the other side when full. Upstream connections come from the
// UpstreamPool and return to it after a clean response.
//
// Header policy: hop-by-hop fields (RFC 9110 section 7.6.1, including any
// the Connection field names) are dropped both ways. Host is the upstream's;
// the client's authority, scheme and address go in X-Forwarded-Host,
// X-Forwarded-Proto and X-Forwarded-For (appended). HTTP/3 cookie crumbs are
// joined into one Cookie field. Framing is recomputed on each side.
//
// Failures: an upstream that refuses or times out is skipped for the next
// one (round-robin order); a reused connection that dies before any
// response byte is retried once on a new connection when the request is
// idempotent and has no body. Otherwise the client gets 502 (504 for a
// timeout), or an aborted response once the head was sent.

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "config.h"
#include "exchange.h"
#include "h1_parser.h"
#include "router.h"

namespace ca {

// The longest-prefix route for a decoded path. A prefix matches whole path
// segments: "/api" matches "/api" and "/api/x" but not "/apix".
const ProxyRoute* match_proxy_route(const Config& config, std::string_view path);

// "." or ".." segments (with '/' or '\' separators), which the upstream
// would resolve differently from the route match.
bool has_dot_segment(std::string_view path);

struct UpstreamRequest {
  std::string head;
  enum class Body : uint8_t { None, Length, Chunked } body = Body::None;
  uint64_t length = 0;  // for Body::Length
};

// The request head for the upstream, or the HTTP status to answer with
// when the request cannot be forwarded safely. `body_empty`: the request is
// known to have no body.
std::expected<UpstreamRequest, int> build_upstream_request(const Request& r, const Upstream& u, bool body_empty);

// The upstream response's fields as sent to the client.
Headers client_response_headers(const H1ResponseHead& head);

std::unique_ptr<Handler> make_proxy_handler(const Config& config, Services& services, Exchange& ex,
                                            const ProxyRoute& route);

}  // namespace ca
