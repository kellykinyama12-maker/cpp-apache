#pragma once

// A child process (a CGI program) with its stdin, stdout and stderr exposed
// as non-blocking handles the event loop can poll.
//
// Windows: the child gets ordinary anonymous pipes (what CGI programs and
// language runtimes expect). Since WSAPoll cannot wait on pipes, a small
// thread per stream copies between each pipe and one end of a loopback
// socket pair; the loop sees the other end. The child inherits only its
// three pipe ends, and runs in a job object that is killed as a whole (the
// child and anything it started) by kill() or when the server exits.
// POSIX: pipes, polled directly; the child gets its own process group.
//
// Nothing from the request reaches the command line: the program and the
// script path come from the configuration and the file system. (Passing
// the query string as arguments is what made CVE-2012-1823 and
// CVE-2024-4577 possible in php-cgi.)

#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "net.h"

namespace ca {

struct ProcessSpec {
  std::filesystem::path program;  // absolute
  std::vector<std::string> args;  // after the program name; UTF-8
  std::vector<std::pair<std::string, std::string>> env;  // the whole environment
  std::filesystem::path cwd;
};

class ChildProcess {
 public:
  // I/O results: bytes (> 0), kEof (read only), kWouldBlock or kError.
  static constexpr long kEof = 0;
  static constexpr long kWouldBlock = -1;
  static constexpr long kError = -2;

  static std::expected<std::unique_ptr<ChildProcess>, std::string> spawn(const ProcessSpec& spec);
  // Kills the child if it is still running.
  ~ChildProcess();
  ChildProcess(const ChildProcess&) = delete;
  ChildProcess& operator=(const ChildProcess&) = delete;

  // Pollable handles (POLLOUT for stdin, POLLIN for the others); invalid
  // once closed.
  net::socket_t stdin_handle() const noexcept;
  net::socket_t stdout_handle() const noexcept;
  net::socket_t stderr_handle() const noexcept;

  long write_stdin(const char* data, size_t len);
  // The child sees EOF on stdin.
  void close_stdin();
  long read_stdout(char* buf, size_t len);
  long read_stderr(char* buf, size_t len);

  // Ends the child and everything it started.
  void kill();
  // The exit code, once the child has exited (non-blocking).
  std::optional<int> exit_code();

  struct Impl;

 private:
  explicit ChildProcess(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

// `name` as an executable: an absolute or relative path that exists, or
// a name found on PATH (with PATHEXT extensions on Windows).
std::optional<std::filesystem::path> find_program(const std::string& name);

// Variables a CGI program needs from the server's own environment to run at
// all (PATH; on Windows also SystemRoot, COMSPEC, TEMP, ...), like
// Apache's default PassEnv.
std::vector<std::pair<std::string, std::string>> system_environment();

}  // namespace ca
