#include "log.h"

#include <chrono>

namespace ca {

namespace {

std::string escape(std::string_view s) {
  // Quotes and control bytes are escaped so log lines cannot be forged.
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c < 0x20 || c == 0x7f) {
      out += std::format("\\x{:02x}", c);
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

}  // namespace

void log_line(Level level, std::string_view message) {
  const char* tag = level == Level::Error ? "error" : level == Level::Warn ? "warn" : "info";
  const std::string line = std::format("{} [{}] {}\n", http_date(std::chrono::system_clock::now()), tag, message);
  std::fputs(line.c_str(), stderr);
  std::fflush(stderr);
}

std::string clf_time(SysTime t) {
  // Reuse the IMF-fixdate fields: "Sun, 06 Nov 1994 08:49:37 GMT".
  const std::string d = http_date(t);
  return std::format("[{}/{}/{}:{} +0000]", d.substr(5, 2), d.substr(8, 3), d.substr(12, 4), d.substr(17, 8));
}

std::string format_access(const AccessEntry& e) {
  const Request& r = *e.request;
  const auto referer = r.headers.get("referer");
  const auto agent = r.headers.get("user-agent");
  return std::format("{} - - {} \"{} {} {}\" {} {} \"{}\" \"{}\"", r.peer.empty() ? "-" : r.peer, clf_time(e.time),
                     escape(r.method), escape(r.target), r.protocol, e.status, e.bytes,
                     referer ? escape(*referer) : "-", agent ? escape(*agent) : "-");
}

AccessLog::AccessLog(bool enabled, const std::optional<std::filesystem::path>& file) {
  if (!enabled) return;
  if (file) {
    out_ = std::fopen(file->string().c_str(), "ab");
    owned_ = out_ != nullptr;
    if (!out_) log_error("cannot open access log {}", file->string());
  } else {
    out_ = stdout;
  }
}

AccessLog::~AccessLog() {
  if (owned_) std::fclose(out_);
}

void AccessLog::write(const AccessEntry& e) {
  if (!out_) return;
  const std::string line = format_access(e) + "\n";
  std::lock_guard lock(mu_);
  std::fputs(line.c_str(), out_);
  std::fflush(out_);
}

}  // namespace ca
