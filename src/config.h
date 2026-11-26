#pragma once

// Command-line configuration, compatible with dart-apache's `--key=value`
// flags where the features overlap (see docs/PLAN.md). Flags for features
// cpp-apache does not have are rejected, not ignored.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ca {

// Server CIDs route by their first byte (see dispatch.h), so at most 256.
inline constexpr unsigned kMaxWorkers = 64;

struct Upstream {
  std::string host;
  uint16_t port = 80;
  std::string text;  // as configured, for logs
};

struct ProxyRoute {
  std::string prefix;  // URL path prefix, e.g. "/api"
  std::vector<Upstream> upstreams;
};

// How a script file is run: CGI/1.1 (RFC 3875) or a FastCGI responder.
struct ScriptMapping {
  enum class Kind : uint8_t { Cgi, FastCgi };
  Kind kind = Kind::Cgi;
  std::string extension;  // lower-case, with the dot (".php")
  std::string program;    // CGI interpreter; empty: execute the script itself
  Upstream fastcgi;       // FastCGI backend (host:port)
};

struct Config {
  std::string address = "127.0.0.1";
  uint16_t port = 8080;
  std::filesystem::path root;
  std::vector<std::string> directory_index{"index.html"};
  std::string server_name = "localhost";
  std::string server_software = "cpp-apache/0.1.0";

  std::optional<std::filesystem::path> tls_cert, tls_key;
  bool dev = false;  // self-signed certificate for server_name

  bool h3 = false;   // HTTP/3 on UDP `port`
  bool h1 = true;    // HTTP/1.1 on TCP `port`
  bool h1_tls = false;
  std::optional<uint16_t> alt_svc_port;  // advertised with Alt-Svc on HTTP/1.1
  uint64_t alt_svc_max_age = 86400;

  int idle_timeout_seconds = 120;
  uint64_t max_body = 10 * 1024 * 1024;
  std::vector<ProxyRoute> proxy_routes;  // longest prefix first
  int proxy_timeout_seconds = 60;        // upstream connect, then inactivity
  std::vector<ScriptMapping> scripts;    // by extension
  std::vector<std::string> cgi_dirs;     // URL prefixes ("/cgi-bin/") whose files are CGI programs
  std::optional<std::string> front_controller;  // e.g. "/index.php"
  int cgi_timeout_seconds = 60;
  size_t fastcgi_pool = 0;  // FCGI_KEEP_CONN connections per backend; 0: one per request
  std::optional<std::string> spa_fallback;
  bool access_log = true;
  std::optional<std::filesystem::path> access_log_file;
  bool static_cache = false;  // hot static files in memory, per worker
  uint64_t static_cache_max_bytes = 1024 * 1024;
  int grace_seconds = 5;
  uint64_t max_requests = 0;  // per connection; 0: unlimited
  // Event-loop threads. parse_args() defaults to one per logical CPU, as
  // dart-apache does.
  unsigned workers = 1;
  // --reload=PID: ask that server to reload, then exit.
  std::optional<unsigned long> reload_pid;

  bool tls_needed() const { return h3 || h1_tls; }
  // Alt-Svc header value, if HTTP/3 is advertised.
  std::optional<std::string> alt_svc() const;
  // The mapping for a file name's extension (case-insensitive), if any.
  const ScriptMapping* script_for(std::string_view file_name) const;
  // A URL path under one of cgi_dirs.
  bool in_cgi_dir(std::string_view url_path) const;
};

// `cwd` resolves a relative --root. Errors are user-facing messages.
std::expected<Config, std::string> parse_args(std::span<const std::string_view> args,
                                              const std::filesystem::path& cwd);
std::expected<Upstream, std::string> parse_upstream(std::string_view url);
// "host:port" (FastCGI backends).
std::expected<Upstream, std::string> parse_host_port(std::string_view s);

std::string usage();

}  // namespace ca
