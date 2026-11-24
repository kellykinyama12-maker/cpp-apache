#include <array>

#include "log.h"
#include "child_process.h"
#include "reactor.h"
#include "script_handler.h"

namespace ca {

namespace {

class CgiHandler final : public ScriptHandler {
 public:
  CgiHandler(const Config& config, Services& services, Exchange& ex, Resolution res)
      : ScriptHandler(config, services, ex, std::move(res), "cgi " + ex.request().path),
        reactor_(*services.reactor) {}
  ~CgiHandler() override {
    unwatch();
    child_.reset();  // kills it if still running
  }

 private:
  bool start(cq::Instant now) override;
  bool step(cq::Instant now) override;
  void watch() override;
  void stop() override {
    unwatch();
    if (child_) child_->kill();
    child_.reset();
  }
  bool finished() const override { return out_.done() && stderr_eof_; }
  void unwatch() {
    for (Reactor::Id* id : {&in_w_, &out_w_, &err_w_}) {
      if (*id) reactor_.remove(*id);
      *id = 0;
    }
  }

  Reactor& reactor_;
  std::unique_ptr<ChildProcess> child_;
  Reactor::Id in_w_ = 0, out_w_ = 0, err_w_ = 0;
  bool stdin_closed_ = false;
  bool stderr_eof_ = false;
};

bool CgiHandler::start(cq::Instant) {
  ProcessSpec spec;
  if (res_.script && !res_.script->program.empty()) {
    // An interpreter (resolved at startup) given the script's path.
    spec.program = std::filesystem::path(std::u8string(res_.script->program.begin(), res_.script->program.end()));
    spec.args.push_back(path_utf8(res_.file));
  } else {
    spec.program = res_.file;  // the script is the program
  }
  spec.cwd = res_.file.parent_path();
  spec.env = system_environment();
  for (auto& v : cgi_environment(config_, ex_.request(), res_, content_length_)) spec.env.push_back(std::move(v));
  auto child = ChildProcess::spawn(spec);
  if (!child) {
    log_error("{}: {}", tag_, child.error());
    fail(500);
    return false;
  }
  child_ = std::move(*child);
  auto wake = [&ex = ex_] { ex.wake(); };
  in_w_ = reactor_.add(child_->stdin_handle(), 0, wake);
  out_w_ = reactor_.add(child_->stdout_handle(), POLLIN, wake);
  err_w_ = reactor_.add(child_->stderr_handle(), POLLIN, wake);
  return true;
}

bool CgiHandler::step(cq::Instant) {
  bool moved = false;
  // Request body to stdin. A script that does not read it (or exits) just
  // stops receiving it.
  while (!stdin_closed_ && !body_.empty()) {
    const long n = child_->write_stdin(body_.data(), body_.size());
    if (n == ChildProcess::kWouldBlock) break;
    if (n < 0) {
      stdin_closed_ = true;
      break;
    }
    body_.erase(0, static_cast<size_t>(n));
    moved = true;
  }
  if (stdin_closed_) body_.clear();
  if (!stdin_closed_ && body_eof_ && body_.empty()) {
    child_->close_stdin();
    stdin_closed_ = true;
    moved = true;
  }
  std::array<char, 16 * 1024> buf{};
  while (out_.wants_input()) {
    const long n = child_->read_stdout(buf.data(), buf.size());
    if (n == ChildProcess::kWouldBlock) break;
    if (n <= 0) {
      out_.finish();
      moved = true;
      break;
    }
    out_.append(std::string_view(buf.data(), static_cast<size_t>(n)));
    moved = true;
  }
  while (!stderr_eof_) {
    const long n = child_->read_stderr(buf.data(), buf.size());
    if (n == ChildProcess::kWouldBlock) break;
    if (n <= 0) {
      stderr_eof_ = true;
      moved = true;
      break;
    }
    log_stderr(std::string_view(buf.data(), static_cast<size_t>(n)));
    moved = true;
  }
  if (out_.pump()) moved = true;
  if (out_.aborted()) {
    stop();
    stderr_eof_ = true;
  }
  if (out_.finished() && !out_.head_sent() && !out_.bad_head()) {
    // Ended without output: CgiOutput reports the missing head.
    out_.pump();
  }
  if (out_.finished() && !stderr_eof_) {
    // stdout is closed; the script has (nearly) exited. Do not wait for a
    // grandchild that kept stderr open.
    if (child_ && child_->exit_code()) stderr_eof_ = true;
  }
  return moved;
}

void CgiHandler::watch() {
  if (!child_) return;
  reactor_.set_events(in_w_, !stdin_closed_ && !body_.empty() ? POLLOUT : 0);
  reactor_.set_events(out_w_, out_.wants_input() ? POLLIN : 0);
  reactor_.set_events(err_w_, stderr_eof_ ? 0 : POLLIN);
  // stdout closed but the process lingers: look again soon.
  const auto soon = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
  reactor_.set_deadline(out_w_, out_.finished() && !stderr_eof_ ? std::min(deadline_, soon) : deadline_);
}

}  // namespace

std::unique_ptr<Handler> make_cgi_handler(const Config& config, Services& services, Exchange& ex,
                                          Resolution res) {
  return std::make_unique<CgiHandler>(config, services, ex, std::move(res));
}

}  // namespace ca
