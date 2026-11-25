#pragma once

// Owns the listeners and runs the event loop until a stop signal and the
// graceful drain (or its deadline).

#include "config.h"

namespace ca {

// Set from SIGINT/SIGTERM/SIGBREAK (or by tests) to start a graceful shutdown.
void request_stop() noexcept;
// Set from SIGHUP (or the Windows reload event): start a new generation of
// workers with the certificate and access log reopened, and drain the old one.
void request_reload() noexcept;
// `cpp-apache --reload=PID`: SIGHUP on POSIX, the reload event on Windows.
// Returns the process exit code.
int send_reload(unsigned long pid);

// Returns the process exit code.
int run_server(const Config& config);

}  // namespace ca
