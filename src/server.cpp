#include "server.h"

#include <chrono>
#include <csignal>
#include <memory>
#include <optional>
#include <vector>

#include "cgi.h"
#include "h1_listener.h"
#include "h3_listener.h"
#include "log.h"
#include "net.h"
#include "child_process.h"
#include "reactor.h"
#include "tls_context.h"
#include "upstream.h"

namespace ca {

namespace {

volatile std::sig_atomic_t g_stop = 0;
extern "C" void on_stop_signal(int) { g_stop = 1; }

}  // namespace

void request_stop() noexcept { g_stop = 1; }

int run_server(const Config& configured) {
  // Interpreters are found once, at startup: a missing php-cgi is a
  // configuration error, and no lookup ever searches the script's directory.
  Config config = configured;
  for (auto& s : config.scripts) {
    if (s.kind != ScriptMapping::Kind::Cgi || s.program.empty()) continue;
    auto found = find_program(s.program);
    if (!found) {
      log_error("{}: cannot find the CGI program {}", s.extension, s.program);
      return 2;
    }
    s.program = path_utf8(*found);
  }
#ifndef _WIN32
  std::signal(SIGPIPE, SIG_IGN);  // closed pipes and sockets are errors, not signals
#endif
  Reactor reactor;
  UpstreamPool upstreams(config);
  if (auto r = upstreams.resolve(); !r) {
    log_error("{}", r.error());
    return 2;
  }
  Services services{&reactor, &upstreams};
  std::optional<Identity> identity;
  std::optional<cq::tls::ServerConfig> quic;
  std::optional<TlsContext> tcp_tls;
  if (config.tls_needed()) {
    auto id = load_identity(config);
    if (!id) {
      log_error("{}", id.error());
      return 2;
    }
    identity = std::move(*id);
    if (config.h3) {
      auto q = quic_tls(*identity);
      if (!q) {
        log_error("{}", q.error());
        return 2;
      }
      quic = std::move(*q);
    }
    if (config.h1_tls) {
      auto t = TlsContext::create(*identity);
      if (!t) {
        log_error("{}", t.error());
        return 2;
      }
      tcp_tls = std::move(*t);
    }
  }

  AccessLog access_log(config.access_log, config.access_log_file);
  std::unique_ptr<H3Listener> h3;
  std::unique_ptr<H1Listener> h1;
  if (config.h3) {
    h3 = std::make_unique<H3Listener>(config, *quic, access_log, services);
    if (auto r = h3->open(); !r) {
      log_error("{}", r.error());
      return 1;
    }
  }
  if (config.h1) {
    h1 = std::make_unique<H1Listener>(config, tcp_tls ? &*tcp_tls : nullptr, access_log, services);
    if (auto r = h1->open(); !r) {
      log_error("{}", r.error());
      return 1;
    }
  }
  std::signal(SIGINT, on_stop_signal);
  std::signal(SIGTERM, on_stop_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_stop_signal);  // Ctrl+Break / CTRL_BREAK_EVENT on Windows
#endif
  std::string transports;
  if (h3) transports += "HTTP/3";
  if (h1) transports += std::string(transports.empty() ? "" : " + ") + (tcp_tls ? "HTTPS/1.1" : "HTTP/1.1");
  log_info("cpp-apache serving {} on {}:{} ({}){}{}", config.root.string(), config.address, config.port, transports,
           config.alt_svc() ? ", Alt-Svc " + *config.alt_svc() : "",
           config.dev ? ", self-signed certificate" : "");

  auto connections = [&] { return (h3 ? h3->connections() : 0) + (h1 ? h1->connections() : 0); };
  bool stopping = false;
  cq::Instant deadline{};
  std::vector<net::pollfd_t> fds;
  for (;;) {
    const cq::Instant now = Clock::now();
    if (g_stop && !stopping) {
      stopping = true;
      deadline = now + std::chrono::seconds(config.grace_seconds);
      log_info("shutting down ({} connections)", connections());
      if (h3) h3->begin_shutdown(now);
      if (h1) h1->begin_shutdown(now);
    }
    if (stopping && (connections() == 0 || now >= deadline)) {
      log_info("stopped ({} connections still open)", connections());
      return 0;
    }
    if (h3) h3->on_tick(now);
    if (h1) h1->on_tick(now);
    reactor.on_tick(now);
    upstreams.on_tick(now);
    if (h3) h3->run_woken(now);
    if (h1) h1->run_woken(now);

    auto wait = std::chrono::milliseconds(100);
    auto clamp_to = [&](std::optional<cq::Instant> t) {
      if (!t) return;
      const auto until = std::chrono::ceil<std::chrono::milliseconds>(*t - Clock::now());
      wait = std::clamp(until, std::chrono::milliseconds(0), wait);
    };
    if (h3) clamp_to(h3->next_timeout());
    clamp_to(reactor.next_deadline());
    fds.clear();
    if (h3) {
      net::pollfd_t p{};
      p.fd = h3->socket();
      p.events = POLLIN;
      fds.push_back(p);
    }
    if (h1) h1->add_pollfds(fds);
    reactor.add_pollfds(fds);
    if (fds.empty()) return 0;
    const int ready = net::poll(fds.data(), fds.size(), static_cast<int>(wait.count()));
    if (ready <= 0) continue;
    const cq::Instant after = Clock::now();
    if (h3 && (fds[0].revents & (POLLIN | POLLERR))) h3->on_readable(after);
    if (h1) h1->on_poll(fds, after);
    reactor.on_poll(fds);
    if (h3) h3->run_woken(after);
    if (h1) h1->run_woken(after);
  }
}

}  // namespace ca
