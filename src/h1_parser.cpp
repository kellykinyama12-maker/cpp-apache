#include "h1_parser.h"

#include <vector>

namespace ca {

namespace {

bool is_tchar(char c) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
  switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+': case '-': case '.':
    case '^': case '_': case '`': case '|': case '~': return true;
    default: return false;
  }
}

bool is_token(std::string_view s) {
  if (s.empty()) return false;
  for (char c : s) {
    if (!is_tchar(c)) return false;
  }
  return true;
}

std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

H1ParseResult error(int status) {
  H1ParseResult r;
  r.status = H1ParseResult::Status::Error;
  r.error = status;
  return r;
}

// Comma-separated list members (RFC 9110 section 5.6.1), lower-cased.
std::vector<std::string> list_members(std::string_view v) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= v.size()) {
    const size_t end = std::min(v.find(',', start), v.size());
    const std::string_view m = trim_ows(v.substr(start, end - start));
    if (!m.empty()) out.push_back(to_lower(m));
    start = end + 1;
  }
  return out;
}

}  // namespace

H1ParseResult parse_request_head(std::string_view in, const H1Limits& limits) {
  // Empty lines before the request line are ignored (RFC 9112 section 2.2).
  size_t pos = 0;
  while (pos < in.size() && (in[pos] == '\r' || in[pos] == '\n')) {
    if (in[pos] == '\r' && (pos + 1 >= in.size() || in[pos + 1] != '\n')) {
      if (pos + 1 >= in.size()) return {};
      return error(400);
    }
    pos += in[pos] == '\r' ? 2 : 1;
  }
  // The head ends at the first empty line.
  std::vector<std::string_view> lines;
  size_t end = std::string_view::npos;
  size_t line_start = pos;
  for (size_t i = pos; i < in.size(); ++i) {
    if (i - pos > limits.max_head) return error(431);
    const char c = in[i];
    if (c == '\r') {
      if (i + 1 >= in.size()) break;
      if (in[i + 1] != '\n') return error(400);  // bare CR
      continue;
    }
    if (c != '\n') continue;
    std::string_view line = in.substr(line_start, i - line_start);
    if (line.ends_with('\r')) line.remove_suffix(1);
    line_start = i + 1;
    if (line.empty()) {
      end = i + 1;
      break;
    }
    lines.push_back(line);
  }
  if (end == std::string_view::npos) {
    if (in.size() - pos > limits.max_head) return error(431);
    // A request line longer than the target limit cannot be valid.
    if (lines.empty() && in.size() - pos > limits.max_target + 64 && in.find('\n', pos) == std::string_view::npos)
      return error(414);
    return {};
  }

  H1ParseResult r;
  r.status = H1ParseResult::Status::Done;
  r.consumed = end;
  H1Head& h = r.head;

  // request-line = method SP request-target SP HTTP-version
  const std::string_view rl = lines.front();
  const size_t sp1 = rl.find(' ');
  const size_t sp2 = sp1 == std::string_view::npos ? sp1 : rl.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos || rl.find(' ', sp2 + 1) != std::string_view::npos) return error(400);
  const std::string_view method = rl.substr(0, sp1);
  const std::string_view target = rl.substr(sp1 + 1, sp2 - sp1 - 1);
  const std::string_view version = rl.substr(sp2 + 1);
  if (!is_token(method) || target.empty()) return error(400);
  if (target.size() > limits.max_target) return error(414);
  for (unsigned char c : target) {
    if (c <= 0x20 || c == 0x7f) return error(400);
  }
  if (version.size() != 8 || !version.starts_with("HTTP/") || version[6] != '.' || version[5] < '0' ||
      version[5] > '9' || version[7] < '0' || version[7] > '9')
    return error(400);
  if (version[5] != '1') return error(505);
  h.method = std::string(method);
  h.minor = version[7] - '0';

  // Fields.
  if (lines.size() - 1 > limits.max_fields) return error(431);
  for (size_t i = 1; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    if (line.front() == ' ' || line.front() == '\t') return error(400);  // obs-fold
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos) return error(400);
    const std::string_view name = line.substr(0, colon);
    if (!is_token(name)) return error(400);  // includes whitespace before the colon
    const std::string_view value = trim_ows(line.substr(colon + 1));
    for (unsigned char c : value) {
      if ((c < 0x20 && c != '\t') || c == 0x7f) return error(400);
    }
    h.headers.add(name, value);
  }

  // Target: origin-form, or absolute-form reduced to it (RFC 9112 section 3.2).
  std::string_view authority;
  if (target.starts_with('/')) {
    h.target = std::string(target);
  } else if (target.starts_with("http://") || target.starts_with("https://")) {
    std::string_view rest = target.substr(target.find("//") + 2);
    const size_t slash = rest.find_first_of("/?");
    authority = rest.substr(0, slash);
    h.target = slash == std::string_view::npos ? "/" : std::string(rest.substr(slash));
    if (h.target.front() == '?') h.target = "/" + h.target;
    if (authority.empty()) return error(400);
  } else if (target == "*" && h.method == "OPTIONS") {
    h.target = "*";
  } else {
    return error(400);
  }
  const auto hosts = h.headers.get_all("host");
  if (h.minor >= 1 && hosts.size() != 1) return error(400);
  if (hosts.size() > 1) return error(400);
  h.authority = !authority.empty() ? std::string(authority) : hosts.empty() ? "" : std::string(hosts[0]);

  // Framing (RFC 9112 section 6.3).
  const auto te = h.headers.get_all("transfer-encoding");
  const auto cl = h.headers.get_all("content-length");
  if (!te.empty()) {
    if (!cl.empty()) return error(400);  // never trust both
    if (h.minor == 0) return error(400);
    std::vector<std::string> codings;
    for (auto v : te) {
      for (auto& m : list_members(v)) codings.push_back(std::move(m));
    }
    // Only "chunked" is supported, and it must be the final (only) coding.
    if (codings.size() != 1 || codings[0] != "chunked") return error(codings.empty() ? 400 : 501);
    h.chunked = true;
  } else if (!cl.empty()) {
    std::optional<uint64_t> length;
    for (auto v : cl) {
      for (const auto& m : list_members(v)) {
        if (m.empty() || m.size() > 18) return error(400);
        uint64_t n = 0;
        for (char c : m) {
          if (c < '0' || c > '9') return error(400);
          n = n * 10 + static_cast<uint64_t>(c - '0');
        }
        if (length && *length != n) return error(400);
        length = n;
      }
    }
    if (!length) return error(400);
    h.content_length = length;
  }

  // Persistence (RFC 9112 section 9.3).
  bool close = false, keep = false;
  for (auto v : h.headers.get_all("connection")) {
    for (const auto& m : list_members(v)) {
      close = close || m == "close";
      keep = keep || m == "keep-alive";
    }
  }
  h.keep_alive = close ? false : (h.minor >= 1 || keep);
  if (auto expect = h.headers.get("expect")) {
    if (!iequals(trim_ows(*expect), "100-continue")) return error(417);
    h.expect_continue = h.minor >= 1;
  }
  return r;
}

ChunkedDecoder::Status ChunkedDecoder::decode(std::string_view in, std::string& out, size_t max_out,
                                              size_t& consumed) {
  constexpr size_t kMaxLine = 4096;
  constexpr size_t kMaxTrailers = 16 * 1024;
  size_t i = 0;
  size_t produced = 0;
  auto hex = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  while (i < in.size() && state_ != State::Done) {
    const char c = in[i];
    switch (state_) {
      case State::Size: {
        const int v = hex(c);
        if (v >= 0) {
          if (++digits_ > 15) return Status::Error;  // > 2^60
          remaining_ = remaining_ * 16 + static_cast<uint64_t>(v);
          ++i;
        } else if (digits_ == 0) {
          return Status::Error;
        } else if (c == ';' || c == ' ' || c == '\t') {
          state_ = State::Ext;
          line_ = 0;
        } else if (c == '\r') {
          state_ = State::SizeLf;
          ++i;
        } else {
          return Status::Error;
        }
        break;
      }
      case State::Ext:
        // chunk-ext is ignored, but bounded and must not contain bare CR/LF.
        if (c == '\r') {
          state_ = State::SizeLf;
        } else if (c == '\n' || ++line_ > kMaxLine) {
          return Status::Error;
        }
        ++i;
        break;
      case State::SizeLf:
        if (c != '\n') return Status::Error;
        ++i;
        digits_ = 0;
        if (remaining_ == 0) {
          state_ = State::Trailer;
          line_ = 0;
          empty_line_ = true;
        } else {
          state_ = State::Data;
        }
        break;
      case State::Data: {
        if (produced == max_out) {
          consumed = i;
          return Status::More;
        }
        const size_t n =
            static_cast<size_t>(std::min<uint64_t>({remaining_, in.size() - i, static_cast<uint64_t>(max_out - produced)}));
        out.append(in.substr(i, n));
        produced += n;
        remaining_ -= n;
        i += n;
        if (remaining_ == 0) state_ = State::DataCr;
        break;
      }
      case State::DataCr:
        if (c != '\r') return Status::Error;
        state_ = State::DataLf;
        ++i;
        break;
      case State::DataLf:
        if (c != '\n') return Status::Error;
        state_ = State::Size;
        ++i;
        break;
      case State::Trailer:
        if (c == '\r') {
          state_ = State::TrailerLf;
        } else if (c == '\n' || ++trailers_ > kMaxTrailers) {
          return Status::Error;
        } else {
          empty_line_ = false;
        }
        ++i;
        break;
      case State::TrailerLf:
        if (c != '\n') return Status::Error;
        ++i;
        if (empty_line_) {
          state_ = State::Done;
        } else {
          state_ = State::Trailer;
          empty_line_ = true;
        }
        break;
      case State::Done: break;
    }
  }
  consumed = i;
  return state_ == State::Done ? Status::Done : Status::More;
}

}  // namespace ca
