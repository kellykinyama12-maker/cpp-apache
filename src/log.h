#pragma once

// Error log (stderr) and access log (Combined Log Format, a superset of the
// Common Log Format dart-apache writes).

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "http.h"

namespace ca {

enum class Level { Info, Warn, Error };

void log_line(Level level, std::string_view message);

template <class... Args>
void log_info(std::format_string<Args...> fmt, Args&&... args) {
  log_line(Level::Info, std::format(fmt, std::forward<Args>(args)...));
}
template <class... Args>
void log_warn(std::format_string<Args...> fmt, Args&&... args) {
  log_line(Level::Warn, std::format(fmt, std::forward<Args>(args)...));
}
template <class... Args>
void log_error(std::format_string<Args...> fmt, Args&&... args) {
  log_line(Level::Error, std::format(fmt, std::forward<Args>(args)...));
}

struct AccessEntry {
  const Request* request = nullptr;
  int status = 0;
  uint64_t bytes = 0;  // body bytes sent
  SysTime time;
};

// `[10/Oct/2000:13:55:36 +0000]` style timestamp (UTC).
std::string clf_time(SysTime t);
std::string format_access(const AccessEntry& e);

class AccessLog {
 public:
  // stdout when `file` is empty; disabled when !enabled.
  AccessLog(bool enabled, const std::optional<std::filesystem::path>& file);
  ~AccessLog();
  AccessLog(const AccessLog&) = delete;
  AccessLog& operator=(const AccessLog&) = delete;
  // Safe to call from several workers.
  void write(const AccessEntry& e);

 private:
  std::mutex mu_;
  std::FILE* out_ = nullptr;
  bool owned_ = false;
};

}  // namespace ca
