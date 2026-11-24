#include "script_handler.h"

#include <array>

#include "log.h"

namespace ca {

namespace {

constexpr size_t kBodyBuffer = 64 * 1024;
constexpr size_t kMaxStderrLog = 16 * 1024;

// All Content-Length values of a request, which must agree. 400 otherwise.
std::expected<std::optional<uint64_t>, int> declared_length(const Headers& h) {
  std::optional<uint64_t> length;
  for (auto v : h.get_all("content-length")) {
    if (v.empty() || v.size() > 18) return std::unexpected(400);
    uint64_t n = 0;
    for (char c : v) {
      if (c < '0' || c > '9') return std::unexpected(400);
      n = n * 10 + static_cast<uint64_t>(c - '0');
    }
    if (length && *length != n) return std::unexpected(400);
    length = n;
  }
  return length;
}

}  // namespace

ScriptHandler::ScriptHandler(const Config& config, Services& services, Exchange& ex, Resolution res,
                             std::string tag)
    : config_(config), services_(services), ex_(ex), res_(std::move(res)), tag_(tag), out_(ex, std::move(tag)) {}

bool ScriptHandler::resume() {
  if (error_) return error_->resume();
  if (phase_ == Phase::Done) return true;
  if (ex_.cancelled()) {
    stop();
    phase_ = Phase::Done;
    return true;
  }
  const cq::Instant now = std::chrono::steady_clock::now();
  if (phase_ == Phase::Start) {
    deadline_ = now + std::chrono::seconds(config_.cgi_timeout_seconds);
    auto declared = declared_length(ex_.request().headers);
    if (!declared) {
      fail(declared.error());
    } else if (*declared) {
      if (**declared > config_.max_body) {
        fail(413);
      } else {
        content_length_ = **declared;
        streaming_ = content_length_ > 0;
        body_eof_ = content_length_ == 0;
        phase_ = Phase::Running;
      }
    } else if (ex_.body_complete()) {
      body_eof_ = true;
      phase_ = Phase::Running;
    } else {
      phase_ = Phase::Spooling;
    }
    if (phase_ == Phase::Running && !failed_ && !start(now)) failed_ = true;
  }
  if (phase_ == Phase::Spooling && !failed_) {
    if (!spool()) return error_ ? error_->resume() : false;
    phase_ = Phase::Running;
    if (!start(now)) failed_ = true;
  }
  if (error_) return error_->resume();
  if (failed_) {
    phase_ = Phase::Done;
    return true;
  }
  for (int i = 0; i < 64; ++i) {
    bool moved = pull_body();
    if (failed_) break;
    moved = step(now) || moved;
    if (failed_ || finished()) break;
    if (!moved) break;
  }
  if (!failed_ && !finished() && out_.bad_head()) {
    flush_stderr();
    log_warn("{}: missing or malformed response head", tag_);
    fail(502);
  }
  if (!failed_ && !finished() && now >= deadline_) {
    flush_stderr();
    log_warn("{}: timed out after {} s", tag_, config_.cgi_timeout_seconds);
    fail(504);
  }
  if (error_) return error_->resume();
  if (failed_ || finished()) {
    flush_stderr();
    phase_ = Phase::Done;
    return true;
  }
  watch();
  return false;
}

bool ScriptHandler::spool() {
  // The whole body, so that CONTENT_LENGTH is exact.
  std::array<uint8_t, 16 * 1024> buf{};
  for (;;) {
    auto n = ex_.read_body(buf);
    if (!n) {
      fail(n.error() == Error::ExcessiveLoad ? 413 : 400);
      return false;
    }
    if (*n == 0) {
      if (!ex_.body_complete()) return false;  // more later
      content_length_ = body_.size();
      body_eof_ = true;
      return true;
    }
    if (body_.size() + *n > config_.max_body) {
      fail(413);
      return false;
    }
    body_.append(reinterpret_cast<const char*>(buf.data()), *n);
  }
}

bool ScriptHandler::pull_body() {
  if (!streaming_ || body_eof_ || failed_) return false;
  bool moved = false;
  std::array<uint8_t, 16 * 1024> buf{};
  while (body_.size() < kBodyBuffer) {
    auto n = ex_.read_body(buf);
    if (!n) {
      fail(n.error() == Error::ExcessiveLoad ? 413 : 400);
      return true;
    }
    if (*n == 0) {
      if (ex_.body_complete()) {
        if (received_ != content_length_) {
          fail(400);  // shorter than its Content-Length
          return true;
        }
        body_eof_ = true;
        moved = true;
      }
      break;
    }
    received_ += *n;
    if (received_ > content_length_) {
      fail(400);  // longer than its Content-Length
      return true;
    }
    body_.append(reinterpret_cast<const char*>(buf.data()), *n);
    moved = true;
  }
  if (!body_eof_ && received_ == content_length_ && ex_.body_complete()) {
    body_eof_ = true;
    moved = true;
  }
  return moved;
}

void ScriptHandler::fail(int status) {
  stop();
  failed_ = true;
  if (out_.head_sent()) {
    ex_.abort();
    return;
  }
  error_ = error_handler(ex_, status);
}

void ScriptHandler::log_stderr(std::string_view data) {
  for (char c : data) {
    if (c == '\n') {
      flush_stderr();
    } else if (c != '\r' && stderr_line_.size() < 4096) {
      stderr_line_ += c;
    }
  }
}

void ScriptHandler::flush_stderr() {
  if (stderr_line_.empty()) return;
  if (stderr_logged_ < kMaxStderrLog) {
    stderr_logged_ += stderr_line_.size();
    log_warn("{}: {}", tag_, stderr_line_);
    if (stderr_logged_ >= kMaxStderrLog) log_warn("{}: further stderr output not logged", tag_);
  }
  stderr_line_.clear();
}

}  // namespace ca
