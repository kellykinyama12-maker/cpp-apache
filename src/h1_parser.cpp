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

// Splits a head at its first empty line into `lines` (without the empty
// line); `end` is the offset just past it. 0: done, -1: incomplete, else an
// HTTP status for the error.
int collect_lines(std::string_view in, size_t pos, size_t max_head, std::vector<std::string_view>& lines,
                  size_t& end) {
  end = std::string_view::npos;
  size_t line_start = pos;
  for (size_t i = pos; i < in.size(); ++i) {
    if (i - pos > max_head) return 431;
    const char c = in[i];
    if (c == '\r') {
      if (i + 1 >= in.size()) break;
      if (in[i + 1] != '\n') return 400;  // bare CR
      continue;
    }
    if (c != '\n') continue;
    std::string_view line = in.substr(line_start, i - line_start);
    if (line.ends_with('\r')) line.remove_suffix(1);
    line_start = i + 1;
    if (line.empty()) {
      end = i + 1;
      return 0;
    }
    lines.push_back(line);
  }
  if (in.size() - pos > max_head) return 431;
  return -1;
}

// Field lines after the start line. 0 or an HTTP status for the error.
int parse_fields(const std::vector<std::string_view>& lines, size_t max_fields, Headers& headers) {
  if (lines.size() - 1 > max_fields) return 431;
  for (size_t i = 1; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    if (line.front() == ' ' || line.front() == '\t') return 400;  // obs-fold
    const size_t colon = line.find(':');
    if (colon == std::string_view::npos) return 400;
    const std::string_view name = line.substr(0, colon);
    if (!is_token(name)) return 400;  // includes whitespace before the colon
    const std::string_view value = trim_ows(line.substr(colon + 1));
    for (unsigned char c : value) {
      if ((c < 0x20 && c != '\t') || c == 0x7f) return 400;
    }
    headers.add(name, value);
  }
  return 0;
}

// Content-Length values, which must agree. 0 or 400.
int content_length(const std::vector<std::string_view>& values, std::optional<uint64_t>& length) {
  for (auto v : values) {
    const auto members = list_members(v);
    if (members.empty()) return 400;
    for (const auto& m : members) {
      if (m.size() > 18) return 400;
      uint64_t n = 0;
      for (char c : m) {
        if (c < '0' || c > '9') return 400;
        n = n * 10 + static_cast<uint64_t>(c - '0');
      }
      if (length && *length != n) return 400;
      length = n;
    }
  }
  return 0;
}

// Transfer-Encoding codings, in order.
std::vector<std::string> codings(const std::vector<std::string_view>& values) {
  std::vector<std::string> out;
  for (auto v : values) {
    for (auto& m : list_members(v)) out.push_back(std::move(m));
  }
  return out;
}

bool connection_has(const Headers& headers, std::string_view option) {
  for (auto v : headers.get_all("connection")) {
    for (const auto& m : list_members(v)) {
      if (m == option) return true;
    }
  }
  return false;
}

}  // namespace

bool is_field_name(std::string_view s) { return is_token(s); }

std::vector<std::string> connection_options(const Headers& headers) {
  std::vector<std::string> out;
  for (auto v : headers.get_all("connection")) {
    for (auto& m : list_members(v)) out.push_back(std::move(m));
  }
  return out;
}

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
  size_t end = 0;
  if (const int rc = collect_lines(in, pos, limits.max_head, lines, end); rc != 0) {
    if (rc > 0) return error(rc);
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
  if (const int rc = parse_fields(lines, limits.max_fields, h.headers); rc != 0) return error(rc);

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
    const auto te_codings = codings(te);
    // Only "chunked" is supported, and it must be the final (only) coding.
    if (te_codings.size() != 1 || te_codings[0] != "chunked") return error(te_codings.empty() ? 400 : 501);
    h.chunked = true;
  } else if (!cl.empty()) {
    if (const int rc = content_length(cl, h.content_length); rc != 0) return error(rc);
  }

  // Persistence (RFC 9112 section 9.3).
  const bool close = connection_has(h.headers, "close");
  const bool keep = connection_has(h.headers, "keep-alive");
  h.keep_alive = close ? false : (h.minor >= 1 || keep);
  if (auto expect = h.headers.get("expect")) {
    if (!iequals(trim_ows(*expect), "100-continue")) return error(417);
    h.expect_continue = h.minor >= 1;
  }
  return r;
}

H1ResponseResult parse_response_head(std::string_view in, bool head_request, const H1Limits& limits) {
  H1ResponseResult r;
  auto fail = [] {
    H1ResponseResult e;
    e.status = H1ResponseResult::Status::Error;
    return e;
  };
  std::vector<std::string_view> lines;
  size_t end = 0;
  if (const int rc = collect_lines(in, 0, limits.max_head, lines, end); rc != 0) {
    if (rc > 0) return fail();
    return r;
  }
  if (lines.empty()) return fail();
  // status-line = HTTP-version SP status-code SP [ reason-phrase ]
  const std::string_view sl = lines.front();
  if (sl.size() < 12 || !sl.starts_with("HTTP/1.") || sl[7] < '0' || sl[7] > '9' || sl[8] != ' ') return fail();
  int status = 0;
  for (size_t i = 9; i < 12; ++i) {
    if (sl[i] < '0' || sl[i] > '9') return fail();
    status = status * 10 + (sl[i] - '0');
  }
  if (status < 100 || (sl.size() > 12 && sl[12] != ' ')) return fail();
  H1ResponseHead& h = r.head;
  h.status = status;
  h.minor = sl[7] - '0';
  if (parse_fields(lines, limits.max_fields, h.headers) != 0) return fail();
  r.status = H1ResponseResult::Status::Done;
  r.consumed = end;
  h.keep_alive = !connection_has(h.headers, "close") && (h.minor >= 1 || connection_has(h.headers, "keep-alive"));

  // Body length (RFC 9112 section 6.3). An upstream sending both
  // Transfer-Encoding and Content-Length, or disagreeing lengths, is not
  // trusted at all: either could be what a later hop believes.
  const auto te = h.headers.get_all("transfer-encoding");
  const auto cl = h.headers.get_all("content-length");
  if (!te.empty() && !cl.empty()) return fail();
  if (content_length(cl, h.content_length) != 0) return fail();
  if (head_request || status < 200 || status == 204 || status == 304) {
    h.body = H1ResponseHead::Body::None;
  } else if (!te.empty()) {
    const auto te_codings = codings(te);
    if (te_codings.empty()) return fail();
    if (te_codings.back() == "chunked" && te_codings.size() == 1) {
      h.body = H1ResponseHead::Body::Chunked;
    } else {
      // Another coding (which this proxy cannot undo) or chunked not last:
      // the body ends at close.
      h.body = H1ResponseHead::Body::Close;
      h.keep_alive = false;
    }
  } else if (h.content_length) {
    h.body = H1ResponseHead::Body::Length;
  } else {
    h.body = H1ResponseHead::Body::Close;
    h.keep_alive = false;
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
