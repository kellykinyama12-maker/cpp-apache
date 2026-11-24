#pragma once

// Owns the listeners and runs the event loop until a stop signal and the
// graceful drain (or its deadline).

#include "config.h"

namespace ca {

// Set from SIGINT/SIGTERM/SIGBREAK (or by tests) to start a graceful shutdown.
void request_stop() noexcept;

// Returns the process exit code.
int run_server(const Config& config);

}  // namespace ca
