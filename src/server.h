#pragma once

// Owns the listeners and runs the event loop until a stop signal and the
// graceful drain (or its deadline).

#include <csignal>
#include <expected>
#include <memory>
#include <string>

#include "config.h"
#include "cq/tls/server.h"

namespace ca {

// The TLS identity: the configured PEM chain and key (the key must match
// the leaf certificate), or with --dev a fresh self-signed certificate.
std::expected<cq::tls::ServerConfig, std::string> load_tls(const Config& config);

// Set from SIGINT/SIGTERM (or by tests) to start a graceful shutdown.
void request_stop() noexcept;

// Returns the process exit code.
int run_server(const Config& config);

}  // namespace ca
