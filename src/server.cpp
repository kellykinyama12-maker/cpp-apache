#include "server.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

#include "cgi.h"
#include "child_process.h"
#include "dispatch.h"
#include "h1_listener.h"
#include "h3_listener.h"
#include "log.h"
#include "net.h"
#include "reactor.h"
#include "tls_context.h"
#include "upstream.h"

namespace ca {

namespace {

// Lock-free, so safe to set from a signal handler; every worker polls it.
std::atomic<bool> g_stop{false};
extern "C" void on_stop_signal(int) { g_stop.store(true, std::memory_order_relaxed); }

#ifdef __linux__
// Each worker binds its own SO_REUSEPORT sockets.
constexpr bool kSocketPerWorker = true;
#else
// One socket for all: Windows SO_REUSEADDR does not spread UDP datagrams
// (and would let other processes bind the port), so a dispatcher thread
// reads it and workers poll the shared TCP listener.
constexpr bool kSocketPerWorker = false;
#endif

// What every worker shares (read-only, or internally synchronized).
struct Shared {
  const Config& config;
  const cq::tls::ServerConfig* quic = nullptr;
  const TlsContext* tcp_tls = nullptr;
  AccessLog& access_log;
};

// One event loop with its own connections, upstream pool and handlers.
class Worker {
 public:
  Worker(unsigned id, const Shared& shared) : id_(id), shared_(shared), upstreams_(shared.config) {}

  std::expected<void, std::string> init(std::optional<H3Ingress> h3, std::shared_ptr<net::Socket> tcp) {
    if (auto r = upstreams_.resolve(); !r) return r;
    const Config& c = shared_.config;
    if (h3) h3_ = std::make_unique<H3Listener>(c, *shared_.quic, shared_.access_log, services_, std::move(*h3));
    if (tcp) h1_ = std::make_unique<H1Listener>(c, shared_.tcp_tls, shared_.access_log, services_, std::move(tcp));
    return {};
  }

  int run() {
    const Config& config = shared_.config;
    auto connections = [&] { return (h3_ ? h3_->connections() : 0) + (h1_ ? h1_->connections() : 0); };
    bool stopping = false;
    cq::Instant deadline{};
    std::vector<net::pollfd_t> fds;
    for (;;) {
      const cq::Instant now = Clock::now();
      if (g_stop.load(std::memory_order_relaxed) && !stopping) {
        stopping = true;
        deadline = now + std::chrono::seconds(config.grace_seconds);
        if (id_ == 0 || connections() > 0) log_info("{}shutting down ({} connections)", tag(), connections());
        if (h3_) h3_->begin_shutdown(now);
        if (h1_) h1_->begin_shutdown(now);
      }
      if (stopping && (connections() == 0 || now >= deadline)) {
        if (id_ == 0 || connections() > 0) log_info("{}stopped ({} connections still open)", tag(), connections());
        if (h3_ && config.workers > 1) {
          const H3Stats& s = h3_->stats();
          log_info("{}HTTP/3: {} connections, {} datagrams forwarded to their owner", tag(), s.accepted,
                   s.forwarded);
        }
        return 0;
      }
      if (h3_) h3_->on_tick(now);
      if (h1_) h1_->on_tick(now);
      reactor_.on_tick(now);
      upstreams_.on_tick(now);
      if (h3_) h3_->run_woken(now);
      if (h1_) h1_->run_woken(now);

      auto wait = std::chrono::milliseconds(100);
      auto clamp_to = [&](std::optional<cq::Instant> t) {
        if (!t) return;
        const auto until = std::chrono::ceil<std::chrono::milliseconds>(*t - Clock::now());
        wait = std::clamp(until, std::chrono::milliseconds(0), wait);
      };
      if (h3_) clamp_to(h3_->next_timeout());
      clamp_to(reactor_.next_deadline());
      fds.clear();
      size_t udp_at = SIZE_MAX, inbox_at = SIZE_MAX;
      auto add = [&](net::socket_t fd, size_t& at) {
        if (fd == net::kInvalid) return;
        at = fds.size();
        net::pollfd_t p{};
        p.fd = fd;
        p.events = POLLIN;
        fds.push_back(p);
      };
      if (h3_) {
        add(h3_->socket(), udp_at);
        add(h3_->inbox_fd(), inbox_at);
      }
      if (h1_) h1_->add_pollfds(fds);
      reactor_.add_pollfds(fds);
      if (fds.empty()) return 0;
      const int ready = net::poll(fds.data(), fds.size(), static_cast<int>(wait.count()));
      if (ready <= 0) continue;
      const cq::Instant after = Clock::now();
      if (udp_at != SIZE_MAX && (fds[udp_at].revents & (POLLIN | POLLERR))) h3_->on_readable(after);
      if (inbox_at != SIZE_MAX && fds[inbox_at].revents) h3_->on_inbox(after);
      if (h1_) h1_->on_poll(fds, after);
      reactor_.on_poll(fds);
      if (h3_) h3_->run_woken(after);
      if (h1_) h1_->run_woken(after);
    }
  }

 private:
  std::string tag() const { return shared_.config.workers > 1 ? std::format("worker {}: ", id_) : std::string(); }

  unsigned id_;
  const Shared& shared_;
  Reactor reactor_;
  UpstreamPool upstreams_;
  Services services_{&reactor_, &upstreams_};
  std::unique_ptr<H3Listener> h3_;
  std::unique_ptr<H1Listener> h1_;
};

// Reads the shared UDP socket and hands each datagram to the worker that
// owns its connection (new connections: by peer address).
void dispatch_udp(net::socket_t sock, const std::vector<Inbox*>& inboxes, const std::atomic<bool>& done) {
  const auto n = static_cast<unsigned>(inboxes.size());
  std::vector<DatagramBatch> out(n);
  std::vector<uint8_t> buf(2048);  // larger than any datagram we accept
  while (!done.load(std::memory_order_relaxed)) {
    net::pollfd_t p{};
    p.fd = sock;
    p.events = POLLIN;
    if (net::poll(&p, 1, 100) <= 0) continue;
    for (int i = 0; i < 64; ++i) {
      sockaddr_storage from{};
      net::socklen_type from_len = sizeof(from);
      const auto r = recvfrom(sock, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                              reinterpret_cast<sockaddr*>(&from), &from_len);
      if (r < 0) {
#ifdef _WIN32
        if (net::last_error() == WSAEMSGSIZE) continue;  // larger than we allow: dropped
#endif
        break;
      }
      if (r == 0) continue;
      const std::span<const uint8_t> d(buf.data(), static_cast<size_t>(r));
      const unsigned w = datagram_owner(d, n).value_or(peer_worker(from, n));
      out[w].add(d, from, from_len);
    }
    for (unsigned w = 0; w < n; ++w) {
      if (out[w].empty()) continue;
      inboxes[w]->push(out[w]);
      inboxes[w]->notify();
    }
  }
}

}  // namespace

void request_stop() noexcept { g_stop.store(true, std::memory_order_relaxed); }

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
  const Shared shared{config, quic ? &*quic : nullptr, tcp_tls ? &*tcp_tls : nullptr, access_log};
  const unsigned n = config.workers;
  const bool reuse = n > 1;

  // Sockets: one per worker, or one shared by all.
  auto open_udp = [&]() -> std::expected<std::shared_ptr<net::Socket>, std::string> {
    auto s = net::bind_udp(config.address, config.port, reuse);
    if (!s) return std::unexpected(s.error());
    return std::make_shared<net::Socket>(std::move(*s));
  };
  auto open_tcp = [&]() -> std::expected<std::shared_ptr<net::Socket>, std::string> {
    auto s = net::listen_tcp(config.address, config.port, 512, reuse);
    if (!s) return std::unexpected(s.error());
    return std::make_shared<net::Socket>(std::move(*s));
  };
  std::shared_ptr<net::Socket> shared_udp, shared_tcp;
  if (!kSocketPerWorker || n == 1) {
    if (config.h3) {
      auto s = open_udp();
      if (!s) {
        log_error("{}", s.error());
        return 1;
      }
      shared_udp = std::move(*s);
    }
    if (config.h1) {
      auto s = open_tcp();
      if (!s) {
        log_error("{}", s.error());
        return 1;
      }
      shared_tcp = std::move(*s);
    }
  }
  std::vector<std::unique_ptr<Inbox>> inboxes;
  std::vector<Inbox*> inbox_ptrs;
  if (config.h3 && n > 1) {
    for (unsigned i = 0; i < n; ++i) {
      inboxes.push_back(std::make_unique<Inbox>());
      if (auto r = inboxes.back()->open(); !r) {
        log_error("{}", r.error());
        return 1;
      }
      inbox_ptrs.push_back(inboxes.back().get());
    }
  }
  const bool dispatcher = config.h3 && n > 1 && !kSocketPerWorker;

  std::vector<std::unique_ptr<Worker>> workers;
  for (unsigned i = 0; i < n; ++i) {
    auto w = std::make_unique<Worker>(i, shared);
    std::optional<H3Ingress> h3;
    std::shared_ptr<net::Socket> tcp = shared_tcp;
    if (config.h3) {
      H3Ingress in;
      in.worker = i;
      in.workers = n;
      in.socket = shared_udp;
      if (!in.socket) {
        auto s = open_udp();
        if (!s) {
          log_error("{}", s.error());
          return 1;
        }
        in.socket = std::move(*s);
      }
      in.reads_socket = !dispatcher;
      if (n > 1) {
        in.inbox = inbox_ptrs[i];
        in.peers = inbox_ptrs;
      }
      h3 = std::move(in);
    }
    if (config.h1 && !tcp) {
      auto s = open_tcp();
      if (!s) {
        log_error("{}", s.error());
        return 1;
      }
      tcp = std::move(*s);
    }
    if (auto r = w->init(std::move(h3), std::move(tcp)); !r) {
      log_error("{}", r.error());
      return 2;
    }
    workers.push_back(std::move(w));
  }
  // The dispatcher reads the shared socket until every worker has stopped.
  std::shared_ptr<net::Socket> dispatch_sock = dispatcher ? shared_udp : nullptr;
  shared_udp.reset();  // the workers hold it now
  shared_tcp.reset();

  std::signal(SIGINT, on_stop_signal);
  std::signal(SIGTERM, on_stop_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_stop_signal);  // Ctrl+Break / CTRL_BREAK_EVENT on Windows
#endif
  std::string transports;
  if (config.h3) transports += "HTTP/3";
  if (config.h1) transports += std::string(transports.empty() ? "" : " + ") + (tcp_tls ? "HTTPS/1.1" : "HTTP/1.1");
  log_info("cpp-apache serving {} on {}:{} ({}, {} worker{}){}{}", config.root.string(), config.address, config.port,
           transports, n, n == 1 ? "" : "s", config.alt_svc() ? ", Alt-Svc " + *config.alt_svc() : "",
           config.dev ? ", self-signed certificate" : "");

  if (n == 1) return workers[0]->run();

  std::atomic<bool> dispatch_done{false};
  std::thread dispatch_thread;
  if (dispatch_sock) {
    dispatch_thread = std::thread([&] { dispatch_udp(dispatch_sock->get(), inbox_ptrs, dispatch_done); });
  }
  std::vector<int> codes(n, 0);
  std::vector<std::thread> threads;
  for (unsigned i = 0; i < n; ++i) threads.emplace_back([&, i] { codes[i] = workers[i]->run(); });
  for (auto& t : threads) t.join();
  dispatch_done.store(true);
  if (dispatch_thread.joinable()) dispatch_thread.join();
  return *std::max_element(codes.begin(), codes.end());
}

}  // namespace ca
