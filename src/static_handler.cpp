#include "static_handler.h"

#include <charconv>
#include <chrono>
#include <format>
#include <system_error>

#include "log.h"
#include "mime.h"

namespace ca {

namespace fs = std::filesystem;

namespace {

constexpr size_t kChunk = 64 * 1024;

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

StaticResponse generated(int status, const Request& r) {
  StaticResponse s;
  s.status = status;
  const std::string title = std::format("{} {}", status, reason_phrase(status));
  s.body = std::format("<!doctype html>\n<title>{0}</title>\n<h1>{0}</h1>\n", title);
  s.headers.add("content-type", "text/html; charset=UTF-8");
  s.headers.add("content-length", std::to_string(s.body.size()));
  s.send_body = r.method != "HEAD";
  return s;
}

// RFC 9110 section 8.8.3: entity-tag lists, "*" and weak comparison.
struct TagList {
  bool any = false;
  std::vector<std::string_view> tags;
};
TagList parse_tags(const Headers& h, std::string_view name) {
  TagList list;
  for (std::string_view v : h.get_all(name)) {
    size_t start = 0;
    while (start <= v.size()) {
      const size_t end = std::min(v.find(',', start), v.size());
      const std::string_view t = trim(v.substr(start, end - start));
      start = end + 1;
      if (t == "*") list.any = true;
      else if (!t.empty()) list.tags.push_back(t);
    }
  }
  return list;
}
std::string_view opaque(std::string_view tag) { return tag.starts_with("W/") ? tag.substr(2) : tag; }
bool strong_match(std::string_view a, std::string_view b) {
  return !a.starts_with("W/") && !b.starts_with("W/") && a == b;
}
bool weak_match(std::string_view a, std::string_view b) { return opaque(a) == opaque(b); }

struct ByteRange {
  uint64_t first = 0;
  uint64_t last = 0;  // inclusive
};
enum class RangeResult { Ignore, Satisfiable, Unsatisfiable };

// A single "bytes=" range (RFC 9110 section 14.1.2). Several ranges, other
// units and syntax errors are ignored: the whole file is sent.
RangeResult parse_range(std::string_view v, uint64_t size, ByteRange& out) {
  v = trim(v);
  if (!v.starts_with("bytes=")) return RangeResult::Ignore;
  v = trim(v.substr(6));
  if (v.empty() || v.find(',') != std::string_view::npos) return RangeResult::Ignore;
  const size_t dash = v.find('-');
  if (dash == std::string_view::npos) return RangeResult::Ignore;
  auto number = [](std::string_view s, uint64_t& n) {
    if (s.empty() || s.size() > 19) return false;
    n = 0;
    for (char c : s) {
      if (c < '0' || c > '9') return false;
      n = n * 10 + static_cast<uint64_t>(c - '0');
    }
    return true;
  };
  const std::string_view a = trim(v.substr(0, dash));
  const std::string_view b = trim(v.substr(dash + 1));
  uint64_t first = 0, last = 0;
  if (a.empty()) {
    // Suffix range: the last N bytes.
    if (!number(b, last)) return RangeResult::Ignore;
    if (last == 0 || size == 0) return RangeResult::Unsatisfiable;
    out.first = last >= size ? 0 : size - last;
    out.last = size - 1;
    return RangeResult::Satisfiable;
  }
  if (!number(a, first)) return RangeResult::Ignore;
  if (b.empty()) {
    last = UINT64_MAX;
  } else if (!number(b, last) || last < first) {
    return RangeResult::Ignore;
  }
  if (first >= size) return RangeResult::Unsatisfiable;
  out.first = first;
  out.last = std::min(last, size - 1);
  return RangeResult::Satisfiable;
}

}  // namespace

StaticResponse plan_static(const Config& config, const Request& r, const Resolution& res) {
  if (r.method != "GET" && r.method != "HEAD") {
    StaticResponse s = generated(405, r);
    s.headers.add("allow", "GET, HEAD");
    return s;
  }
  // The resolution as given, or the SPA shell: copied only for the fallback.
  const Resolution* chosen = &res;
  Resolution spa;
  if (res.kind == Resolution::Kind::NotFound && config.spa_fallback) {
    // Client-side routing: an extensionless miss gets the app shell; a
    // missing asset (with an extension) still 404s.
    const std::string_view last = std::string_view(r.path).substr(r.path.rfind('/') + 1);
    if (last.find('.') == std::string_view::npos) {
      spa = resolve(config, *config.spa_fallback, *config.spa_fallback, "");
      if (spa.kind == Resolution::Kind::File) chosen = &spa;
    }
  }
  const Resolution& target = *chosen;
  switch (target.kind) {
    case Resolution::Kind::Redirect: {
      StaticResponse s = generated(301, r);
      s.headers.add("location", target.location);
      return s;
    }
    case Resolution::Kind::Forbidden: return generated(403, r);
    case Resolution::Kind::NotFound: return generated(404, r);
    case Resolution::Kind::Script: return generated(500, r);
    case Resolution::Kind::File: break;
  }

  // Size and time from the resolver's stat: no second look at the file.
  const uint64_t size = target.info.size;
  const auto sys = SysTime(std::chrono::duration_cast<SysTime::duration>(std::chrono::nanoseconds(target.info.mtime_ns)));
  const SysTime modified = std::chrono::floor<std::chrono::seconds>(sys);
  // "size-mtime" in hex, without std::format (measurable per request). Two
  // 64-bit hex numbers and three characters always fit.
  char tag[2 * 16 + 3];
  char* p = tag;
  *p++ = '"';
  p = std::to_chars(p, tag + 17, size, 16).ptr;
  *p++ = '-';
  p = std::to_chars(p, p + 16, static_cast<uint64_t>(target.info.mtime_ns), 16).ptr;
  *p++ = '"';
  const std::string_view etag(tag, static_cast<size_t>(p - tag));
  const std::string last_modified = http_date(modified);

  StaticResponse s;
  s.file = target.file;
  s.handle = target.handle;
  s.content = target.content;
  s.send_body = r.method != "HEAD";
  auto validators = [&](StaticResponse& out) {
    out.headers.add("etag", etag);
    out.headers.add("last-modified", last_modified);
  };

  // Preconditions, in the order of RFC 9110 section 13.2.2.
  const TagList if_match = parse_tags(r.headers, "if-match");
  if (if_match.any || !if_match.tags.empty()) {
    bool ok = if_match.any;
    for (auto t : if_match.tags) ok = ok || strong_match(t, etag);
    if (!ok) return generated(412, r);
  } else if (auto ius = r.headers.get("if-unmodified-since")) {
    if (auto t = parse_http_date(*ius); t && modified > *t) return generated(412, r);
  }
  const TagList if_none = parse_tags(r.headers, "if-none-match");
  bool not_modified = false;
  if (if_none.any || !if_none.tags.empty()) {
    not_modified = if_none.any;
    for (auto t : if_none.tags) not_modified = not_modified || weak_match(t, etag);
  } else if (auto ims = r.headers.get("if-modified-since")) {
    if (auto t = parse_http_date(*ims); t && modified <= *t) not_modified = true;
  }
  if (not_modified) {
    s.status = 304;
    s.send_body = false;
    validators(s);
    return s;
  }

#ifdef _WIN32
  s.headers.add("content-type", mime_type_for(target.file.filename().string()));
#else
  s.headers.add("content-type", mime_type_for(target.file.native()));  // no path or string copy
#endif
  s.headers.add("accept-ranges", "bytes");
  validators(s);
  ByteRange range;
  RangeResult rr = RangeResult::Ignore;
  if (auto h = r.headers.get("range"); h && r.method == "GET") {
    rr = parse_range(*h, size, range);
    if (rr != RangeResult::Ignore) {
      if (auto ir = r.headers.get("if-range")) {
        // A validator that no longer matches means "send it all".
        const std::string_view v = trim(*ir);
        bool same = false;
        if (v.starts_with('"') || v.starts_with("W/")) {
          same = strong_match(v, etag);
        } else if (auto t = parse_http_date(v)) {
          same = *t == modified;
        }
        if (!same) rr = RangeResult::Ignore;
      }
    }
  }
  if (rr == RangeResult::Unsatisfiable) {
    StaticResponse e = generated(416, r);
    e.headers.add("content-range", std::format("bytes */{}", size));
    return e;
  }
  if (rr == RangeResult::Satisfiable) {
    s.status = 206;
    s.offset = range.first;
    s.length = range.last - range.first + 1;
    s.headers.add("content-range", std::format("bytes {}-{}/{}", range.first, range.last, size));
  } else {
    s.status = 200;
    s.length = size;
  }
  s.headers.add("content-length", std::to_string(s.length));
  if (s.length == 0) s.send_body = false;
  return s;
}

bool StaticHandler::resume() {
  if (ex_.cancelled()) state_ = State::Done;
  switch (state_) {
    case State::Done: return true;
    case State::Start: {
      plan_ = plan_static(config_, ex_.request(), resolution_);
      const bool from_file = plan_.send_body && plan_.body.empty() && plan_.length > 0;
      const bool body = plan_.send_body && (from_file || !plan_.body.empty());
      if (from_file && plan_.content && plan_.offset + plan_.length <= plan_.content->size()) {
        // In memory: sent straight from the shared bytes.
        content_ = plan_.content;
        offset_ = plan_.offset;
        remaining_ = plan_.length;
      } else if (from_file) {
        if (plan_.handle && plan_.handle->is_open()) file_ = std::move(*plan_.handle);
        if (!file_.is_open() && !file_.open(plan_.file)) {
          log_error("cannot read {}", plan_.file.string());
          plan_ = StaticResponse{};
          plan_.status = 500;
          plan_.headers.add("content-length", "0");
          if (!ex_.send_head(500, plan_.headers, true)) ex_.abort();
          state_ = State::Done;
          return true;
        }
        offset_ = plan_.offset;
        remaining_ = plan_.length;
      }
      if (!ex_.send_head(plan_.status, plan_.headers, !body)) {
        ex_.abort();
        state_ = State::Done;
        return true;
      }
      if (!body) {
        state_ = State::Done;
        return true;
      }
      if (!from_file) {
        buf_.assign(plan_.body.begin(), plan_.body.end());
        remaining_ = 0;
      }
      state_ = State::Body;
      [[fallthrough]];
    }
    case State::Body:
      while (content_) {
        auto n = ex_.send_body(Bytes(reinterpret_cast<const uint8_t*>(content_->data()) + offset_,
                                     static_cast<size_t>(remaining_)),
                               true);
        if (!n) {
          ex_.abort();
          state_ = State::Done;
          return true;
        }
        offset_ += *n;
        remaining_ -= *n;
        if (remaining_ == 0) {
          content_.reset();
          state_ = State::Done;
          return true;
        }
        if (*n == 0) return false;  // wait for credit
      }
      for (;;) {
        if (buf_off_ == buf_.size() && !fill()) {
          ex_.abort();
          state_ = State::Done;
          return true;
        }
        const bool last = remaining_ == 0;
        auto n = ex_.send_body(Bytes(buf_).subspan(buf_off_), last);
        if (!n) {
          ex_.abort();
          state_ = State::Done;
          return true;
        }
        buf_off_ += *n;
        if (buf_off_ < buf_.size()) return false;  // wait for credit
        if (last) {
          state_ = State::Done;
          return true;
        }
      }
  }
  return true;
}

bool StaticHandler::fill() {
  // Next chunk of the file; false when it ends early (truncated meanwhile).
  const size_t want = static_cast<size_t>(std::min<uint64_t>(remaining_, kChunk));
  buf_.resize(want);
  buf_off_ = 0;
  size_t got = 0;
  while (got < want) {
    const long long n = file_.read_at(offset_ + got, buf_.data() + got, want - got);
    if (n <= 0) {
      log_error("{} changed while it was sent", plan_.file.string());
      return false;
    }
    got += static_cast<size_t>(n);
  }
  offset_ += want;
  remaining_ -= want;
  if (remaining_ == 0) file_.close();
  return true;
}

}  // namespace ca
