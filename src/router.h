#pragma once

// Picks the handler for a request: reverse-proxy routes (longest prefix
// first), then the document root (scripts, files, front controller, SPA
// fallback).

#include <memory>

#include "config.h"
#include "exchange.h"

namespace ca {

class Reactor;
class UpstreamPool;
class StaticCache;

// Loop-wide state that handlers share. The pointers are null when the
// server has no proxy routes, or no --static-cache.
struct Services {
  Reactor* reactor = nullptr;
  UpstreamPool* upstreams = nullptr;
  StaticCache* static_cache = nullptr;
};

std::unique_ptr<Handler> route(const Config& config, Services& services, Exchange& ex);

// A fixed response with a short HTML body (errors from the transport).
std::unique_ptr<Handler> error_handler(Exchange& ex, int status);

}  // namespace ca
