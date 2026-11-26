#include "server.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>

#include <cerrno>
#endif

#include "cgi.h"
#include "child_process.h"
#include "dispatch.h"
#include "h1_listener.h"
#include "h3_listener.h"
#include "log.h"
#include "net.h"
#include "reactor.h"
#include "static_cache.h"
#include "tls_context.h"
#include "upstream.h"

namespace ca {

namespace {

// Lock-free, so safe to set from a signal handler; workers and the
// supervisor poll them.
std::atomic<bool> g_stop{false};
std::atomic<bool> g_reload{false};
extern "C" void on_stop_signal(int) { g_stop.store(true, std::memory_order_relaxed); }
#ifdef SIGHUP
extern "C" void on_reload_signal(int) { g_reload.store(true, std::memory_order_relaxed); }
#endif

#ifdef __linux__
// Each worker slot has its own SO_REUSEPORT sockets.
constexpr bool kSocketPerWorker = true;
#else
// One socket for all: Windows SO_REUSEADDR does not spread UDP datagrams
// (and would let other processes bind the port), so a dispatcher thread
// reads it and workers poll the shared TCP listener.
constexpr bool kSocketPerWorker = false;
#endif

#ifdef _WIN32
std::wstring reload_event_name(unsigned long pid) { return L"Local\\cpp-apache-reload-" + std::to_wstring(pid); }
#endif

// What a generation's workers share (read-only, or internally synchronized).
struct Shared {
  const Config& config;
  const cq::tls::ServerConfig* quic = nullptr;
  const TlsContext* tcp_tls = nullptr;
  AccessLog& access_log;
};

// One event loop with its own connections, upstream pool and handlers.
class Worker {
 public:
  Worker(unsigned gen, unsigned id, const Shared& shared, const std::atomic<bool>& drain)
      : gen_(gen), id_(id), shared_(shared), drain_(drain), upstreams_(shared.config) {
    if (shared.config.static_cache) {
      static_cache_ = std::make_unique<StaticCache>(shared.config.static_cache_max_bytes);
      services_.static_cache = static_cache_.get();
    }
  }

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
      const bool stop = g_stop.load(std::memory_order_relaxed);
      if ((stop || drain_.load(std::memory_order_relaxed)) && !stopping) {
        // A drain without a stop is a reload: the next generation runs.
        stopping = true;
        deadline = now + std::chrono::seconds(config.grace_seconds);
        if (id_ == 0 || connections() > 0) {
          log_info("{}{} ({} connections)", tag(), stop ? "shutting down" : "draining after reload", connections());
        }
        if (h3_) h3_->begin_shutdown(now, !stop);
        if (h1_) h1_->begin_shutdown(now);
      }
      if (stopping && (connections() == 0 || now >= deadline)) {
        if (id_ == 0 || connections() > 0) log_info("{}stopped ({} connections still open)", tag(), connections());
        if (h3_ && (config.workers > 1 || gen_ > 0)) {
          const H3Stats& s = h3_->stats();
          log_info("{}HTTP/3: {} connections, {} datagrams forwarded to their owner", tag(), s.accepted,
                   s.forwarded);
        }
        if (static_cache_) {
          log_info("{}static cache: {} hits, {} misses, {} files ({} bytes)", tag(), static_cache_->hits(),
                   static_cache_->misses(), static_cache_->entries(), static_cache_->bytes());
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
  std::string tag() const {
    if (gen_ == 0 && shared_.config.workers == 1) return {};
    return gen_ == 0 ? std::format("worker {}: ", id_) : std::format("worker {}.{}: ", gen_, id_);
  }

  unsigned gen_, id_;
  const Shared& shared_;
  const std::atomic<bool>& drain_;
  Reactor reactor_;
  UpstreamPool upstreams_;
  std::unique_ptr<StaticCache> static_cache_;
  Services services_{&reactor_, &upstreams_};
  std::unique_ptr<H3Listener> h3_;
  std::unique_ptr<H1Listener> h1_;
};

// Sockets and routes that outlive every generation: a reload must not
// change which socket a flow arrives on (new SO_REUSEPORT sockets would
// rehash the established flows over the group).
struct Listeners {
  std::vector<std::shared_ptr<net::Socket>> udp, tcp;  // one per worker, or one shared
  std::unique_ptr<Router> router;
  bool dispatcher = false;  // a thread reads the one UDP socket

  std::shared_ptr<net::Socket> udp_for(unsigned i) const { return udp.empty() ? nullptr : udp[udp.size() == 1 ? 0 : i]; }
  std::shared_ptr<net::Socket> tcp_for(unsigned i) const { return tcp.empty() ? nullptr : tcp[tcp.size() == 1 ? 0 : i]; }
};

// A set of workers with the TLS identity and access log they were started
// with. A reload starts the next one and drains this one.
struct Generation {
  unsigned number = 0;
  std::optional<Identity> identity;
  std::optional<cq::tls::ServerConfig> quic;
  std::optional<TlsContext> tcp_tls;
  std::unique_ptr<AccessLog> access_log;
  std::unique_ptr<Shared> shared;
  std::atomic<bool> drain{false};
  std::atomic<unsigned> running{0};
  std::vector<std::unique_ptr<Worker>> workers;
  std::vector<std::thread> threads;

  ~Generation() {
    for (auto& t : threads) {
      if (t.joinable()) t.join();
    }
  }
};

std::expected<std::unique_ptr<Generation>, std::string> make_generation(const Config& config, unsigned number,
                                                                        Listeners& l) {
  auto g = std::make_unique<Generation>();
  g->number = number;
  if (config.tls_needed()) {
    // Read again on every reload: a renewed certificate takes effect.
    auto id = load_identity(config);
    if (!id) return std::unexpected(id.error());
    g->identity = std::move(*id);
    if (config.h3) {
      auto q = quic_tls(*g->identity);
      if (!q) return std::unexpected(q.error());
      g->quic = std::move(*q);
    }
    if (config.h1_tls) {
      auto t = TlsContext::create(*g->identity);
      if (!t) return std::unexpected(t.error());
      g->tcp_tls = std::move(*t);
    }
  }
  // Reopened on every reload, so a rotated log file is let go.
  g->access_log = std::make_unique<AccessLog>(config.access_log, config.access_log_file);
  g->shared = std::make_unique<Shared>(Shared{config, g->quic ? &*g->quic : nullptr,
                                              g->tcp_tls ? &*g->tcp_tls : nullptr, *g->access_log});
  for (unsigned i = 0; i < config.workers; ++i) {
    auto w = std::make_unique<Worker>(number, i, *g->shared, g->drain);
    std::optional<H3Ingress> h3;
    if (config.h3) {
      H3Ingress in;
      in.self = Owner{number & 1, i};
      in.socket = l.udp_for(i);
      in.reads_socket = !l.dispatcher;
      in.router = l.router.get();
      h3 = std::move(in);
    }
    if (auto r = w->init(std::move(h3), l.tcp_for(i)); !r) return std::unexpected(r.error());
    g->workers.push_back(std::move(w));
  }
  return g;
}

void start(Generation& g, Router* router) {
  for (unsigned i = 0; i < g.workers.size(); ++i) {
    if (router) {
      const Owner o{g.number & 1, i};
      // Datagrams left from the previous generation of this parity are
      // for connections that are gone.
      DatagramBatch stale;
      router->inbox(o).take(stale);
      router->set_active(o, true);
    }
    g.running.fetch_add(1);
    g.threads.emplace_back([&g, i] {
      g.workers[i]->run();
      g.running.fetch_sub(1);
    });
  }
}

void retire(Generation& g, Router* router) {
  for (auto& t : g.threads) t.join();
  g.threads.clear();
  if (router) {
    for (unsigned i = 0; i < g.workers.size(); ++i) router->set_active(Owner{g.number & 1, i}, false);
  }
}

// Reads the shared UDP socket and hands each datagram to the worker that
// owns its connection (new connections: the current generation, by peer
// address).
void dispatch_udp(net::socket_t sock, Router& router, const std::atomic<bool>& done) {
  const unsigned n = router.workers();
  std::vector<DatagramBatch> out(2 * n);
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
      auto owner = datagram_owner(d, n);
      if (!owner || !router.find(*owner)) owner = Owner{router.current(), peer_worker(from, n)};
      out[owner->gen * n + owner->worker].add(d, from, from_len);
    }
    for (unsigned slot = 0; slot < out.size(); ++slot) {
      if (out[slot].empty()) continue;
      Inbox& to = router.inbox(Owner{slot / n, slot % n});
      to.push(out[slot]);
      to.notify();
    }
  }
}

}  // namespace

void request_stop() noexcept { g_stop.store(true, std::memory_order_relaxed); }
void request_reload() noexcept { g_reload.store(true, std::memory_order_relaxed); }

int send_reload(unsigned long pid) {
#ifdef _WIN32
  HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, reload_event_name(pid).c_str());
  if (!ev) {
    log_error("no cpp-apache with process ID {} in this session", pid);
    return 1;
  }
  const bool ok = SetEvent(ev);
  CloseHandle(ev);
  return ok ? 0 : 1;
#else
  if (kill(static_cast<pid_t>(pid), SIGHUP) != 0) {
    log_error("cannot signal process {}: {}", pid, net::error_text(errno));
    return 1;
  }
  return 0;
#endif
}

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
  const unsigned n = config.workers;
  const bool per_worker = kSocketPerWorker && n > 1;
  Listeners l;
  for (unsigned i = 0; i < (per_worker ? n : 1u); ++i) {
    if (config.h3) {
      auto s = net::bind_udp(config.address, config.port, per_worker);
      if (!s) {
        log_error("{}", s.error());
        return 1;
      }
      l.udp.push_back(std::make_shared<net::Socket>(std::move(*s)));
    }
    if (config.h1) {
      auto s = net::listen_tcp(config.address, config.port, 512, per_worker);
      if (!s) {
        log_error("{}", s.error());
        return 1;
      }
      l.tcp.push_back(std::make_shared<net::Socket>(std::move(*s)));
    }
  }
  if (config.h3) {
    l.router = std::make_unique<Router>(n);
    if (auto r = l.router->open(); !r) {
      log_error("{}", r.error());
      return 1;
    }
    l.dispatcher = !kSocketPerWorker && n > 1;
  }

  auto first = make_generation(config, 0, l);
  if (!first) {
    log_error("{}", first.error());
    return 2;
  }
  std::unique_ptr<Generation> current = std::move(*first), old;

  std::signal(SIGINT, on_stop_signal);
  std::signal(SIGTERM, on_stop_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_stop_signal);  // Ctrl+Break / CTRL_BREAK_EVENT on Windows
#endif
#ifdef SIGHUP
  std::signal(SIGHUP, on_reload_signal);
#endif
#ifdef _WIN32
  // `cpp-apache --reload=PID` sets this event (Windows has no SIGHUP).
  HANDLE reload_event = CreateEventW(nullptr, FALSE, FALSE, reload_event_name(GetCurrentProcessId()).c_str());
#endif
  std::string transports;
  if (config.h3) transports += "HTTP/3";
  if (config.h1) {
    transports += std::string(transports.empty() ? "" : " + ") + (config.h1_tls ? "HTTPS/1.1" : "HTTP/1.1");
  }
  log_info("cpp-apache serving {} on {}:{} ({}, {} worker{}){}{}", config.root.string(), config.address, config.port,
           transports, n, n == 1 ? "" : "s", config.alt_svc() ? ", Alt-Svc " + *config.alt_svc() : "",
           config.dev ? ", self-signed certificate" : "");

  Router* router = l.router.get();
  std::atomic<bool> dispatch_done{false};
  std::thread dispatch_thread;
  if (l.dispatcher) {
    dispatch_thread = std::thread([&] { dispatch_udp(l.udp[0]->get(), *router, dispatch_done); });
  }
  if (router) router->set_current(0);
  start(*current, router);

  // The supervisor: reloads, retires drained generations, and waits for
  // the workers once a stop was requested.
  while (!g_stop.load(std::memory_order_relaxed)) {
#ifdef _WIN32
    if (reload_event && WaitForSingleObject(reload_event, 100) == WAIT_OBJECT_0) g_reload.store(true);
#else
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
#endif
    if (old && old->running.load() == 0) {
      retire(*old, router);
      log_info("generation {} drained", old->number);
      old.reset();
    }
    if (current->running.load() == 0) break;  // the workers ended on their own
    if (!g_reload.exchange(false)) continue;
    if (old) {
      log_warn("reload ignored: generation {} is still draining", old->number);
      continue;
    }
    auto next = make_generation(config, current->number + 1, l);
    if (!next) {
      log_error("reload failed, still serving generation {}: {}", current->number, next.error());
      continue;
    }
    // New connections go to the new generation from here on; the old one
    // drains, and its connections' datagrams keep reaching it by CID.
    if (router) router->set_current((*next)->number);
    start(**next, router);
    current->drain.store(true);
    log_info("reload: generation {} started ({} worker{}), generation {} draining", (*next)->number, n,
             n == 1 ? "" : "s", current->number);
    old = std::move(current);
    current = std::move(*next);
  }
  if (old) retire(*old, router);
  retire(*current, router);
  dispatch_done.store(true);
  if (dispatch_thread.joinable()) dispatch_thread.join();
#ifdef _WIN32
  if (reload_event) CloseHandle(reload_event);
#endif
  return 0;
}

}  // namespace ca
