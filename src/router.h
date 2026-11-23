#pragma once

// Picks the handler for a request: reverse-proxy routes (longest prefix
// first), then the document root (scripts, files, front controller, SPA
// fallback).

#include <memory>

#include "config.h"
#include "exchange.h"

namespace ca {

std::unique_ptr<Handler> route(const Config& config, Exchange& ex);

// A fixed response with a short HTML body (errors from the transport).
std::unique_ptr<Handler> error_handler(Exchange& ex, int status);

}  // namespace ca
