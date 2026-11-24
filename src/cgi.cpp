#include "cgi.h"

#include <algorithm>

#include "h1_parser.h"
#include "log.h"

namespace ca {

namespace {

constexpr size_t kMaxHead = 64 * 1024;
constexpr size_t kBuffer = 64 * 1024;

bool cgi_header_name(std::string_view name) {
  if (name.empty()) return false;
  for (char c : name) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
  }
  return true;
}

std::string variable_name(std::string_view field) {
  std::string out = "HTTP_";
  for (char c : field) out += c == '-' ? '_' : static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
  return out;
}

bool hop_by_hop(std::string_view name) {
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" || name == "te" ||
         name == "trailer" || name == "transfer-encoding" || name == "upgrade";
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

}  // namespace

std::string path_utf8(const std::filesystem::path& p) {
  const std::u8string s = p.u8string();
  return std::string(s.begin(), s.end());
}

Environment cgi_environment(const Config& config, const Request& r, const Resolution& res,
                            uint64_t content_length) {
  Environment env;
  auto set = [&](std::string name, std::string value) { env.emplace_back(std::move(name), std::move(value)); };
  set("GATEWAY_INTERFACE", "CGI/1.1");
  set("SERVER_SOFTWARE", config.server_software);
  set("SERVER_NAME", config.server_name);
  set("SERVER_ADDR", config.address);
  set("SERVER_PORT", std::to_string(config.port));
  set("SERVER_PROTOCOL", r.protocol.empty() ? "HTTP/1.1" : r.protocol);
  set("REQUEST_METHOD", r.method);
  set("REQUEST_URI", r.target);
  set("REQUEST_SCHEME", r.scheme);
  set("QUERY_STRING", r.query);
  set("DOCUMENT_ROOT", path_utf8(config.root));
  set("SCRIPT_NAME", res.script_name);
  set("SCRIPT_FILENAME", path_utf8(res.file));
  if (!res.path_info.empty()) {
    set("PATH_INFO", res.path_info);
    std::filesystem::path translated = config.root;
    translated += std::filesystem::path(std::u8string(res.path_info.begin(), res.path_info.end()));
    set("PATH_TRANSLATED", path_utf8(translated.make_preferred()));
  }
  set("REMOTE_ADDR", r.peer);
  set("REMOTE_PORT", std::to_string(r.peer_port));
  // php-cgi refuses to run without it (cgi.force_redirect); Apache sets it.
  set("REDIRECT_STATUS", "200");
  if (r.scheme == "https") set("HTTPS", "on");
  if (auto ct = r.headers.get("content-type")) set("CONTENT_TYPE", std::string(*ct));
  if (content_length > 0 || r.headers.contains("content-length") || r.method == "POST" || r.method == "PUT" ||
      r.method == "PATCH")
    set("CONTENT_LENGTH", std::to_string(content_length));

  // HTTP_* variables, one per field name.
  std::vector<std::pair<std::string, std::string>> fields;
  for (const auto& [name, value] : r.headers) {
    if (!cgi_header_name(name) || name == "proxy" || name == "content-type" || name == "content-length") continue;
    auto it = std::find_if(fields.begin(), fields.end(), [&](const auto& f) { return f.first == name; });
    if (it == fields.end()) {
      fields.emplace_back(name, value);
    } else {
      it->second += name == "cookie" ? "; " : ", ";
      it->second += value;
    }
  }
  bool host = false;
  for (auto& [name, value] : fields) {
    host = host || name == "host";
    set(variable_name(name), std::move(value));
  }
  // HTTP/3 carries the host in :authority.
  if (!host && !r.authority.empty()) set("HTTP_HOST", r.authority);
  return env;
}

CgiOutput::CgiOutput(Exchange& ex, std::string tag) : ex_(ex), tag_(std::move(tag)) {}

void CgiOutput::append(std::string_view data) {
  if (done_ || discard_) return;
  in_.append(data);
}

void CgiOutput::finish() { eof_ = true; }

bool CgiOutput::wants_input() const {
  if (done_ || eof_) return false;
  if (discard_) return true;
  return in_.size() < (head_sent_ ? kBuffer : kMaxHead + 1);
}

bool CgiOutput::parse_head() {
  // Lines end with LF or CRLF; the head ends at the first empty line.
  struct Field {
    std::string_view name, value;
  };
  std::vector<Field> fields;
  size_t pos = 0;
  size_t end = std::string::npos;
  std::vector<std::string_view> preamble;
  while (pos < in_.size()) {
    const size_t nl = in_.find('\n', pos);
    if (nl == std::string::npos) break;
    std::string_view line(in_.data() + pos, nl - pos);
    // "\r\r\n" too: text-mode stdout on Windows turns a script's "\r\n" into it.
    while (line.ends_with('\r')) line.remove_suffix(1);
    const size_t next = nl + 1;
    if (line.empty()) {
      if (fields.empty()) {  // no head at all
        bad_head_ = true;
        return false;
      }
      end = next;
      break;
    }
    const size_t colon = line.find(':');
    const std::string_view name = colon == std::string_view::npos ? std::string_view{} : line.substr(0, colon);
    if (!is_field_name(name)) {
      if (!fields.empty()) {
        bad_head_ = true;
        return false;
      }
      preamble.push_back(line);
      pos = next;
      continue;
    }
    const std::string_view value = trim(line.substr(colon + 1));
    for (unsigned char c : value) {
      if ((c < 0x20 && c != '\t') || c == 0x7f) {
        bad_head_ = true;
        return false;
      }
    }
    fields.push_back({name, value});
    pos = next;
  }
  if (end == std::string::npos) {
    if (in_.size() > kMaxHead || eof_) bad_head_ = true;
    return false;
  }
  for (auto line : preamble) log_warn("{}: output before the response head dropped: {}", tag_, line);

  int status = 0;
  bool location = false, content_type = false;
  Headers headers;
  for (const auto& f : fields) {
    const std::string name = to_lower(f.name);
    if (name == "status") {
      const std::string_view v = f.value;
      if (v.size() < 3 || (v.size() > 3 && v[3] != ' ')) {
        bad_head_ = true;
        return false;
      }
      status = 0;
      for (size_t i = 0; i < 3; ++i) {
        if (v[i] < '0' || v[i] > '9') {
          bad_head_ = true;
          return false;
        }
        status = status * 10 + (v[i] - '0');
      }
      if (status < 200 || status > 599) {
        bad_head_ = true;
        return false;
      }
      continue;
    }
    if (hop_by_hop(name)) continue;
    if (name == "content-length") {
      if (f.value.empty() || f.value.size() > 18 || remaining_) {
        bad_head_ = true;
        return false;
      }
      uint64_t n = 0;
      for (char c : f.value) {
        if (c < '0' || c > '9') {
          bad_head_ = true;
          return false;
        }
        n = n * 10 + static_cast<uint64_t>(c - '0');
      }
      remaining_ = n;
    }
    location = location || name == "location";
    content_type = content_type || name == "content-type";
    headers.add(name, f.value);
  }
  if (status == 0) status = location ? 302 : 200;  // RFC 3875 section 6.2.3
  in_.erase(0, end);

  discard_ = ex_.request().method == "HEAD" || status == 204 || status == 304;
  if (!content_type && !discard_) headers.add("content-type", "text/html; charset=UTF-8");
  const bool no_body = discard_ || (remaining_ && *remaining_ == 0);
  head_sent_ = true;
  if (!ex_.send_head(status, headers, no_body)) {
    aborted_ = done_ = true;
    return true;
  }
  if (no_body) {
    // Keep reading (and dropping) the script's output so it can finish.
    discard_ = true;
    in_.clear();
  }
  return true;
}

bool CgiOutput::pump() {
  if (done_) return false;
  bool moved = false;
  if (!head_sent_) {
    if (!parse_head()) return false;
    moved = true;
    if (done_) return true;
  }
  if (discard_) {
    in_.clear();
    if (eof_) done_ = true;
    return moved || done_;
  }
  if (remaining_ && in_.size() > *remaining_) {
    if (!warned_extra_) log_warn("{}: output beyond Content-Length dropped", tag_);
    warned_extra_ = true;
    in_.resize(static_cast<size_t>(*remaining_));
  }
  for (;;) {
    const bool last = eof_ || (remaining_ && *remaining_ == in_.size());
    if (in_.empty() && !last) break;
    if (last && remaining_ && in_.size() < *remaining_) {
      // Ended short of its Content-Length: send what there is, then abort
      // so the client does not take it for the whole body.
      if (!in_.empty()) {
        auto n = ex_.send_body(Bytes(reinterpret_cast<const uint8_t*>(in_.data()), in_.size()), false);
        if (!n) {
          aborted_ = done_ = true;
          return true;
        }
        *remaining_ -= *n;
        in_.erase(0, *n);
        if (!in_.empty()) break;
      }
      log_warn("{}: output ended before its Content-Length", tag_);
      ex_.abort();
      aborted_ = done_ = true;
      return true;
    }
    auto n = ex_.send_body(Bytes(reinterpret_cast<const uint8_t*>(in_.data()), in_.size()), last);
    if (!n) {
      aborted_ = done_ = true;
      return true;
    }
    if (*n > 0) moved = true;
    if (remaining_) *remaining_ -= *n;
    in_.erase(0, *n);
    if (!in_.empty()) break;  // no credit
    if (last) {
      done_ = true;
      if (remaining_ && *remaining_ == 0 && !eof_) discard_ = true;  // drop anything after the declared body
      if (discard_) done_ = eof_;
      moved = true;
      break;
    }
  }
  return moved;
}

}  // namespace ca
