#include "config.h"

#include <algorithm>
#include <charconv>
#include <map>
#include <thread>

#include "fsutil.h"
#include "http.h"

namespace ca {

namespace {

template <class T>
std::optional<T> to_number(std::string_view s) {
  T v{};
  const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || p != s.data() + s.size()) return std::nullopt;
  return v;
}

std::vector<std::string> split(std::string_view s, char sep) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= s.size()) {
    const size_t end = std::min(s.find(sep, start), s.size());
    std::string_view part = s.substr(start, end - start);
    while (!part.empty() && part.front() == ' ') part.remove_prefix(1);
    while (!part.empty() && part.back() == ' ') part.remove_suffix(1);
    if (!part.empty()) out.emplace_back(part);
    start = end + 1;
  }
  return out;
}

// dart-apache options cpp-apache does not implement (Dart CGI, WebTransport,
// the response micro-cache): an explicit error, not a silent no-op.
constexpr std::string_view kUnsupported[] = {
    "dart-cgi", "dart-exe", "laravel", "wt-path", "wt-bridge-path", "wt-ticket-path", "wt-ticket-key",
    "cache", "cache-max-bytes",
};

constexpr std::string_view kValueOptions[] = {
    "address", "port", "root", "server-name", "tls-cert", "tls-key", "advertise-h3", "idle-timeout",
    "max-body", "proxy", "spa-fallback", "access-log", "grace-seconds", "max-requests", "directory-index",
    "workers", "alt-svc-max-age", "php-cgi", "php-fpm", "front-controller", "cgi", "cgi-dir", "fastcgi",
    "cgi-timeout", "proxy-timeout", "fastcgi-pool", "reload", "static-cache-max-bytes",
};
// Options that may be given more than once.
constexpr std::string_view kRepeatable[] = {"proxy", "cgi", "cgi-dir", "fastcgi"};
constexpr std::string_view kFlags[] = {"dev", "http3", "https", "h3-only", "spa", "no-access-log", "help",
                                     "static-cache"};

template <size_t N>
bool one_of(std::string_view s, const std::string_view (&set)[N]) {
  return std::find(std::begin(set), std::end(set), s) != std::end(set);
}

}  // namespace

std::optional<std::string> Config::alt_svc() const {
  if (!alt_svc_port || !h3) return std::nullopt;
  return "h3=\":" + std::to_string(*alt_svc_port) + "\"; ma=" + std::to_string(alt_svc_max_age);
}

const ScriptMapping* Config::script_for(std::string_view file_name) const {
  const size_t slash = file_name.find_last_of("/\\");
  const size_t dot = file_name.rfind('.');
  if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) return nullptr;
  const std::string_view ext = file_name.substr(dot);
  for (const ScriptMapping& m : scripts) {
    if (iequals(m.extension, ext)) return &m;
  }
  return nullptr;
}

bool Config::in_cgi_dir(std::string_view url_path) const {
  for (const auto& dir : cgi_dirs) {
    if (url_path.size() > dir.size() && url_path.starts_with(dir)) return true;
  }
  return false;
}

std::expected<Upstream, std::string> parse_host_port(std::string_view s) {
  auto u = parse_upstream("http://" + std::string(s));
  if (!u) return std::unexpected("want host:port, got " + std::string(s));
  if (s.find(':') == std::string_view::npos) return std::unexpected("FastCGI address needs a port: " + std::string(s));
  u->text = std::string(s);
  return u;
}

std::expected<Upstream, std::string> parse_upstream(std::string_view url) {
  Upstream u;
  u.text = std::string(url);
  constexpr std::string_view kHttp = "http://";
  if (!url.starts_with(kHttp)) {
    if (url.starts_with("https://")) return std::unexpected("https upstreams are not supported yet: " + u.text);
    return std::unexpected("upstream must be http://host:port: " + u.text);
  }
  std::string_view rest = url.substr(kHttp.size());
  if (const size_t slash = rest.find('/'); slash != std::string_view::npos) {
    if (rest.substr(slash) != "/") return std::unexpected("upstream must not have a path: " + u.text);
    rest = rest.substr(0, slash);
  }
  std::string_view host = rest;
  if (rest.starts_with('[')) {
    const size_t close = rest.find(']');
    if (close == std::string_view::npos) return std::unexpected("bad upstream address: " + u.text);
    host = rest.substr(1, close - 1);
    rest = rest.substr(close + 1);
    if (!rest.empty() && !rest.starts_with(':')) return std::unexpected("bad upstream address: " + u.text);
    if (!rest.empty()) rest.remove_prefix(1);
    else rest = {};
    if (!rest.empty()) {
      auto port = to_number<uint16_t>(rest);
      if (!port || *port == 0) return std::unexpected("bad upstream port: " + u.text);
      u.port = *port;
    }
  } else if (const size_t colon = rest.rfind(':'); colon != std::string_view::npos) {
    host = rest.substr(0, colon);
    auto port = to_number<uint16_t>(rest.substr(colon + 1));
    if (!port || *port == 0) return std::unexpected("bad upstream port: " + u.text);
    u.port = *port;
  }
  if (host.empty()) return std::unexpected("upstream has no host: " + u.text);
  u.host = std::string(host);
  return u;
}

std::expected<Config, std::string> parse_args(std::span<const std::string_view> args,
                                              const std::filesystem::path& cwd) {
  Config c;
  std::map<std::string, std::string, std::less<>> values;
  std::map<std::string, std::vector<std::string>, std::less<>> lists;
  std::vector<std::string> flags;
  for (std::string_view a : args) {
    if (!a.starts_with("--")) return std::unexpected("unexpected argument: " + std::string(a));
    const size_t eq = a.find('=');
    const std::string name(a.substr(2, eq == std::string_view::npos ? std::string_view::npos : eq - 2));
    if (one_of(name, kUnsupported)) return std::unexpected("--" + name + " is not supported by cpp-apache");
    if (eq == std::string_view::npos) {
      if (!one_of(name, kFlags)) {
        if (one_of(name, kValueOptions)) return std::unexpected("--" + name + " needs a value (--" + name + "=...)");
        return std::unexpected("unknown option --" + name);
      }
      flags.push_back(name);
      continue;
    }
    if (!one_of(name, kValueOptions)) return std::unexpected("unknown option --" + name);
    const std::string value(a.substr(eq + 1));
    if (one_of(name, kRepeatable)) {
      lists[name].push_back(value);
    } else {
      values[name] = value;
    }
  }
  const std::vector<std::string>& proxies = lists["proxy"];
  auto has = [&](std::string_view f) { return std::find(flags.begin(), flags.end(), f) != flags.end(); };
  if (has("help")) return std::unexpected(usage());

  if (auto it = values.find("address"); it != values.end()) c.address = it->second;
  if (auto it = values.find("port"); it != values.end()) {
    auto p = to_number<uint16_t>(it->second);
    if (!p || *p == 0) return std::unexpected("bad --port: " + it->second);
    c.port = *p;
  }
  c.root = values.contains("root") ? std::filesystem::path(values["root"]) : cwd;
  if (c.root.is_relative()) c.root = cwd / c.root;
  std::error_code ec;
  // The root as the OS resolves it, so containment checks compare like with like.
  auto real_root = real_path(c.root);
  if (!real_root || !std::filesystem::is_directory(*real_root, ec)) {
    return std::unexpected("--root is not a directory: " + c.root.string());
  }
  c.root = *real_root;
  if (auto it = values.find("server-name"); it != values.end()) c.server_name = it->second;
  if (auto it = values.find("directory-index"); it != values.end()) {
    c.directory_index = split(it->second, ',');
    if (c.directory_index.empty()) return std::unexpected("--directory-index is empty");
    for (const auto& name : c.directory_index) {
      if (name.find_first_of("/\\") != std::string::npos) return std::unexpected("bad --directory-index entry: " + name);
    }
  }
  if (auto it = values.find("tls-cert"); it != values.end()) c.tls_cert = it->second;
  if (auto it = values.find("tls-key"); it != values.end()) c.tls_key = it->second;
  c.dev = has("dev");

  // Transports, as in dart-apache: --http3 adds HTTP/3 on the same port number
  // and makes HTTP/1.1 HTTPS (browsers only honor Alt-Svc over HTTPS);
  // --https alone is HTTPS/1.1 without HTTP/3; neither is plain HTTP/1.1.
  const bool http3 = has("http3");
  const bool h3_only = has("h3-only");
  c.h3 = http3 || h3_only;
  c.h1 = !h3_only;
  c.h1_tls = http3 || has("https");
  if (auto it = values.find("advertise-h3"); it != values.end()) {
    auto p = to_number<uint16_t>(it->second);
    if (!p || *p == 0) return std::unexpected("bad --advertise-h3: " + it->second);
    c.alt_svc_port = *p;
  } else if (http3) {
    c.alt_svc_port = c.port;
  }
  if (auto it = values.find("alt-svc-max-age"); it != values.end()) {
    auto v = to_number<uint64_t>(it->second);
    if (!v) return std::unexpected("bad --alt-svc-max-age: " + it->second);
    c.alt_svc_max_age = *v;
  }
  if (c.tls_needed() && !c.dev && (!c.tls_cert || !c.tls_key)) {
    return std::unexpected("TLS needs --tls-cert=FILE and --tls-key=FILE (or --dev for a self-signed certificate)");
  }

  auto number = [&](std::string_view name, auto& out) -> std::optional<std::string> {
    if (auto it = values.find(name); it != values.end()) {
      auto v = to_number<std::remove_reference_t<decltype(out)>>(it->second);
      if (!v) return "bad --" + std::string(name) + ": " + it->second;
      out = *v;
    }
    return std::nullopt;
  };
  if (auto e = number("idle-timeout", c.idle_timeout_seconds)) return std::unexpected(*e);
  if (auto e = number("max-body", c.max_body)) return std::unexpected(*e);
  if (auto e = number("grace-seconds", c.grace_seconds)) return std::unexpected(*e);
  if (auto e = number("max-requests", c.max_requests)) return std::unexpected(*e);
  if (auto e = number("proxy-timeout", c.proxy_timeout_seconds)) return std::unexpected(*e);
  if (c.idle_timeout_seconds <= 0 || c.grace_seconds < 0 || c.proxy_timeout_seconds <= 0)
    return std::unexpected("timeouts must be positive");
  if (auto it = values.find("workers"); it != values.end() && it->second != "auto") {
    auto v = to_number<unsigned>(it->second);
    if (!v || *v > kMaxWorkers) {
      return std::unexpected("bad --workers (want 1-" + std::to_string(kMaxWorkers) + " or auto): " + it->second);
    }
    c.workers = *v;
  } else {
    c.workers = 0;
  }
  if (c.workers == 0) c.workers = std::clamp(std::thread::hardware_concurrency(), 1u, kMaxWorkers);
  if (auto it = values.find("reload"); it != values.end()) {
    auto v = to_number<unsigned long>(it->second);
    if (!v || *v == 0) return std::unexpected("bad --reload (want a process ID): " + it->second);
    c.reload_pid = *v;
  }

  for (const auto& spec : proxies) {
    // --proxy=/prefix=http://host:port[,http://host2:port]
    const size_t eq = spec.find('=');
    if (eq == std::string::npos || eq == 0 || spec[0] != '/') {
      return std::unexpected("bad --proxy (want /prefix=http://host:port[,...]): " + spec);
    }
    ProxyRoute route;
    route.prefix = spec.substr(0, eq);
    for (const auto& u : split(std::string_view(spec).substr(eq + 1), ',')) {
      auto up = parse_upstream(u);
      if (!up) return std::unexpected(up.error());
      route.upstreams.push_back(std::move(*up));
    }
    if (route.upstreams.empty()) return std::unexpected("--proxy has no upstream: " + spec);
    c.proxy_routes.push_back(std::move(route));
  }
  std::stable_sort(c.proxy_routes.begin(), c.proxy_routes.end(),
                   [](const ProxyRoute& a, const ProxyRoute& b) { return a.prefix.size() > b.prefix.size(); });

  // Script mappings. --php-cgi / --php-fpm are the dart-apache spellings of
  // a .php mapping; unlike dart-apache, PHP is off unless one is given.
  auto add_script = [&](ScriptMapping m) -> std::optional<std::string> {
    if (m.extension.size() < 2 || m.extension[0] != '.' || m.extension.find_first_of("/\\") != std::string::npos)
      return "bad script extension: " + m.extension;
    m.extension = to_lower(m.extension);
    for (const auto& s : c.scripts) {
      if (s.extension == m.extension) return "two handlers for " + m.extension;
    }
    c.scripts.push_back(std::move(m));
    return std::nullopt;
  };
  if (auto it = values.find("php-cgi"); it != values.end()) {
    if (auto e = add_script({ScriptMapping::Kind::Cgi, ".php", it->second, {}})) return std::unexpected(*e);
  }
  if (auto it = values.find("php-fpm"); it != values.end()) {
    auto backend = parse_host_port(it->second);
    if (!backend) return std::unexpected("--php-fpm: " + backend.error());
    if (auto e = add_script({ScriptMapping::Kind::FastCgi, ".php", {}, *backend})) return std::unexpected(*e);
  }
  for (const auto& spec : lists["cgi"]) {
    // --cgi=.ext=PROGRAM (PROGRAM may be empty: run the script itself)
    const size_t eq = spec.find('=');
    if (eq == std::string::npos) return std::unexpected("bad --cgi (want .ext=PROGRAM): " + spec);
    if (auto e = add_script({ScriptMapping::Kind::Cgi, spec.substr(0, eq), spec.substr(eq + 1), {}}))
      return std::unexpected(*e);
  }
  for (const auto& spec : lists["fastcgi"]) {
    // --fastcgi=.ext=host:port
    const size_t eq = spec.find('=');
    if (eq == std::string::npos) return std::unexpected("bad --fastcgi (want .ext=host:port): " + spec);
    auto backend = parse_host_port(spec.substr(eq + 1));
    if (!backend) return std::unexpected("--fastcgi: " + backend.error());
    if (auto e = add_script({ScriptMapping::Kind::FastCgi, spec.substr(0, eq), {}, *backend}))
      return std::unexpected(*e);
  }
  for (auto dir : lists["cgi-dir"]) {
    if (!dir.starts_with('/')) return std::unexpected("--cgi-dir must start with /: " + dir);
    if (!dir.ends_with('/')) dir += '/';
    c.cgi_dirs.push_back(std::move(dir));
  }
  if (auto it = values.find("front-controller"); it != values.end()) {
    if (!it->second.starts_with('/')) return std::unexpected("--front-controller must start with /");
    if (!c.script_for(it->second)) return std::unexpected("--front-controller needs a script mapping for its extension");
    c.front_controller = it->second;
  }
  if (auto e = number("cgi-timeout", c.cgi_timeout_seconds)) return std::unexpected(*e);
  if (c.cgi_timeout_seconds <= 0) return std::unexpected("--cgi-timeout must be positive");
  if (auto e = number("fastcgi-pool", c.fastcgi_pool)) return std::unexpected(*e);
  c.static_cache = has("static-cache");
  if (auto e = number("static-cache-max-bytes", c.static_cache_max_bytes)) return std::unexpected(*e);
  // dart-apache's DirectoryIndex default, when PHP can actually run.
  if (!values.contains("directory-index") && c.script_for("index.php")) c.directory_index = {"index.php", "index.html"};

  if (auto it = values.find("spa-fallback"); it != values.end()) {
    if (!it->second.starts_with('/')) return std::unexpected("--spa-fallback must start with /");
    c.spa_fallback = it->second;
  } else if (has("spa")) {
    c.spa_fallback = "/index.html";
  }
  c.access_log = !has("no-access-log");
  if (auto it = values.find("access-log"); it != values.end()) c.access_log_file = it->second;
  return c;
}

std::string usage() {
  return R"(usage: cpp-apache [options]

  --root=DIR                 document root (default: current directory)
  --address=ADDR             interface to bind (default 127.0.0.1)
  --port=N                   TCP and UDP port (default 8080)
  --http3                    HTTP/3 on UDP --port plus HTTPS/1.1 on TCP, with Alt-Svc
  --https                    HTTPS/1.1 without HTTP/3
  --h3-only                  HTTP/3 only, no TCP listener
  --tls-cert=FILE --tls-key=FILE   PEM certificate chain and private key
  --dev                      self-signed certificate for --server-name
  --server-name=NAME         default localhost
  --advertise-h3=PORT        Alt-Svc port (default: --port with --http3)
  --directory-index=a,b      default index.html
  --spa | --spa-fallback=/index.html   serve this for extensionless misses
  --proxy=/prefix=http://host:port[,http://host2:port]   (repeatable)
  --proxy-timeout=SECONDS    upstream connect and inactivity limit (default 60)
  --php-cgi=PATH             run .php through CGI with this php-cgi
  --php-fpm=HOST:PORT        run .php through FastCGI (php-fpm)
  --cgi=.ext=PROGRAM         CGI mapping (repeatable; empty PROGRAM runs the script)
  --fastcgi=.ext=HOST:PORT   FastCGI mapping (repeatable)
  --cgi-dir=/cgi-bin         every file under this URL path is a CGI program
  --front-controller=/index.php   route requests for missing files here
  --cgi-timeout=SECONDS      default 60
  --fastcgi-pool=N           keep up to N connections per FastCGI backend, per worker
                             (FCGI_KEEP_CONN; N must not exceed its workers).
                             Default 0: a new connection per request
  --idle-timeout=SECONDS     default 120
  --max-body=BYTES           default 10485760
  --max-requests=N           GOAWAY after N requests per connection
  --workers=N|auto           event-loop threads (default auto: one per CPU)
  --reload=PID               make that server reload (new workers, certificate and
                             access log reopened; on POSIX also SIGHUP), then exit
  --grace-seconds=N          shutdown drain deadline (default 5)
  --access-log=FILE | --no-access-log   default: stdout
  --static-cache             keep hot static files in memory (re-checked every second)
  --static-cache-max-bytes=N largest file it holds (default 1048576)
)";
}

}  // namespace ca
