#include "resolver.h"

#include <array>
#include <system_error>
#include <vector>

#include "fsutil.h"
#include "http.h"

#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ca {

namespace fs = std::filesystem;

namespace {

#ifdef _WIN32
bool is_windows_device(std::string_view segment) {
  // CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without an extension.
  const std::string base = to_lower(segment.substr(0, segment.find('.')));
  static constexpr std::array<std::string_view, 4> kNames = {"con", "prn", "aux", "nul"};
  for (auto n : kNames) {
    if (base == n) return true;
  }
  return base.size() == 4 && (base.starts_with("com") || base.starts_with("lpt")) && base[3] >= '1' && base[3] <= '9';
}
#endif

enum class Check : uint8_t { Ok, Forbidden, NotFound };

// Decoded segments become file names, so they must be valid UTF-8 (the
// conversion to a Windows path would fail otherwise).
bool valid_utf8(std::string_view s) {
  size_t i = 0;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    size_t n = 0;
    uint32_t cp = 0;
    if (c < 0x80) {
      ++i;
      continue;
    } else if ((c & 0xe0) == 0xc0) {
      n = 1;
      cp = c & 0x1f;
    } else if ((c & 0xf0) == 0xe0) {
      n = 2;
      cp = c & 0x0f;
    } else if ((c & 0xf8) == 0xf0) {
      n = 3;
      cp = c & 0x07;
    } else {
      return false;
    }
    if (i + n >= s.size()) return false;  // truncated sequence
    for (size_t k = 1; k <= n; ++k) {
      const unsigned char cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3f);
    }
    // Overlong forms, surrogates and values past U+10FFFF.
    if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10ffff ||
        (cp >= 0xd800 && cp <= 0xdfff))
      return false;
    i += n + 1;
  }
  return true;
}

Check check_segment(std::string_view s) {
  if (s == "..") return Check::Forbidden;
  if (!valid_utf8(s)) return Check::NotFound;
  // Hidden files and directories (.env, .git, .htaccess) are denied, as in
  // dart-apache; .well-known stays reachable for ACME and similar.
  if (s.starts_with('.') && s != ".well-known") return Check::Forbidden;
#ifdef _WIN32
  // Another path separator, a drive or stream (":"), or a name Windows
  // rewrites (trailing dot or space) or maps to a device.
  if (s.find_first_of("\\:") != std::string_view::npos) return Check::Forbidden;
  if (s.back() == '.' || s.back() == ' ') return Check::NotFound;
  if (is_windows_device(s)) return Check::NotFound;
  for (unsigned char c : s) {
    if (c < 0x20 || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*') return Check::NotFound;
  }
#endif
  return Check::Ok;
}

// What a path under the root is.
struct Probe {
  std::optional<fs::path> path;  // canonical (equal to the lexical path when no symlink was involved)
  FileInfo info;
  std::shared_ptr<File> file;    // already open, for regular files found by the fast path
  bool escaped = false;          // it resolves outside the root (symlink, junction)
};

#ifdef __linux__
// The root as a directory descriptor for openat2 (per thread; the root does
// not change while the server runs).
int root_fd(const fs::path& root) {
  thread_local std::string path;
  thread_local int fd = -1;
  if (fd < 0 || path != root.native()) {
    if (fd >= 0) ::close(fd);
    fd = ::open(root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    path = root.native();
  }
  return fd;
}
#endif

Probe probe(const fs::path& root, const fs::path& p) {
  Probe r;
#ifdef __linux__
  // Fast path: one openat2 that cannot leave the root and follows no
  // symlink, so the lexical path is the real one. Paths with symlinks take
  // the slow path, which applies the same containment rule.
  const std::string& n = p.native();
  const std::string& rn = root.native();
  if (const int dir = root_fd(root); dir >= 0 && n.starts_with(rn) && (n.size() == rn.size() || n[rn.size()] == '/')) {
    const char* rel = n.size() == rn.size() ? "." : n.c_str() + rn.size() + 1;
    File f;
    switch (f.open_beneath(dir, rel, r.info)) {
      case File::Beneath::Missing: return r;
      case File::Beneath::Opened:
        r.path = p;
        if (f.is_open()) r.file = std::make_shared<File>(std::move(f));
        return r;
      case File::Beneath::Fallback: break;
    }
  }
#endif
  auto canon = real_path(p);
  if (!canon) return r;
  const fs::path rel = canon->lexically_relative(root);
  if (rel.empty() || *rel.begin() == "..") {
    r.escaped = true;
    return r;
  }
  const auto info = file_info(*canon);
  if (!info) return r;
  r.path = std::move(*canon);
  r.info = *info;
  return r;
}

Resolution kind(Resolution::Kind k) {
  Resolution r;
  r.kind = k;
  return r;
}

// PHP sources are never sent as static files, even without a PHP mapping:
// a deployment that forgot --php-cgi must not publish its code.
bool unmapped_script_source(const Config& config, std::string_view name) {
  if (config.script_for(name)) return false;
  const size_t dot = name.rfind('.');
  if (dot == std::string_view::npos) return false;
  const std::string ext = to_lower(name.substr(dot));
  return ext == ".php" || ext == ".phtml" || ext == ".phar";
}

std::string join_url(const std::vector<std::string_view>& segments, size_t count) {
  std::string out;
  for (size_t i = 0; i < count; ++i) {
    out += '/';
    out += segments[i];
  }
  return out.empty() ? "/" : out;
}

}  // namespace

Resolution resolve(const Config& config, std::string_view url_path, std::string_view raw_path,
                   std::string_view query) {
  std::vector<std::string_view> segments;
  size_t start = 0;
  while (start <= url_path.size()) {
    const size_t end = std::min(url_path.find('/', start), url_path.size());
    const std::string_view s = url_path.substr(start, end - start);
    start = end + 1;
    if (s.empty() || s == ".") continue;
    switch (check_segment(s)) {
      case Check::Forbidden: return kind(Resolution::Kind::Forbidden);
      case Check::NotFound: return kind(Resolution::Kind::NotFound);
      case Check::Ok: break;
    }
    segments.push_back(s);
  }
  const fs::path& root = config.root;

  // A mapped script (or a program in a CGI directory) followed by PATH_INFO.
  fs::path candidate = root;
  for (size_t i = 0; i < segments.size(); ++i) {
    candidate /= fs::path(std::u8string(segments[i].begin(), segments[i].end()));
    const std::string url = join_url(segments, i + 1);
    const ScriptMapping* script = config.script_for(segments[i]);
    const bool cgi_dir = config.in_cgi_dir(url);
    if (!script && !cgi_dir) continue;
    const Probe pr = probe(root, candidate);
    if (pr.escaped) return kind(Resolution::Kind::Forbidden);
    if (!pr.path || pr.info.type != FileInfo::Type::Regular) continue;
    Resolution r;
    r.kind = Resolution::Kind::Script;
    r.file = *pr.path;
    r.info = pr.info;
    r.script = script;  // null for a CGI-directory program without a mapping
    r.script_name = url;
    for (size_t j = i + 1; j < segments.size(); ++j) {
      r.path_info += '/';
      r.path_info += segments[j];
    }
    if (!r.path_info.empty() && url_path.ends_with('/')) r.path_info += '/';
    return r;
  }

  const Probe pr = probe(root, candidate);
  if (pr.escaped) return kind(Resolution::Kind::Forbidden);
  if (!pr.path) return kind(Resolution::Kind::NotFound);
  const fs::path& canon = *pr.path;
  if (pr.info.type == FileInfo::Type::Directory) {
    if (!url_path.ends_with('/')) {
      Resolution r;
      r.kind = Resolution::Kind::Redirect;
      r.location = std::string(raw_path) + "/";
      if (!query.empty()) r.location += "?" + std::string(query);
      return r;
    }
    const std::string dir_url = segments.empty() ? "/" : join_url(segments, segments.size()) + "/";
    for (const std::string& index : config.directory_index) {
      const Probe ip = probe(root, canon / fs::path(std::u8string(index.begin(), index.end())));
      if (ip.escaped) return kind(Resolution::Kind::Forbidden);
      if (!ip.path || ip.info.type != FileInfo::Type::Regular) continue;
      Resolution r;
      r.file = *ip.path;
      r.info = ip.info;
      r.handle = ip.file;
      if (const ScriptMapping* script = config.script_for(index)) {
        r.kind = Resolution::Kind::Script;
        r.script = script;
        r.script_name = dir_url + index;
      } else if (unmapped_script_source(config, index)) {
        return kind(Resolution::Kind::Forbidden);
      } else {
        r.kind = Resolution::Kind::File;
      }
      return r;
    }
    // No index: like `Options -Indexes`.
    return kind(Resolution::Kind::Forbidden);
  }
  if (pr.info.type != FileInfo::Type::Regular) return kind(Resolution::Kind::Forbidden);
  if (unmapped_script_source(config, canon.filename().string())) return kind(Resolution::Kind::Forbidden);
  Resolution r;
  r.kind = Resolution::Kind::File;
  r.file = canon;
  r.info = pr.info;
  r.handle = pr.file;
  return r;
}

}  // namespace ca
