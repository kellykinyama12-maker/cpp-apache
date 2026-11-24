#pragma once

// Reverse-proxy upstreams: addresses resolved once at startup, round-robin
// selection per route, and a bounded pool of idle keep-alive connections per
// upstream. A pooled connection is checked before reuse (the upstream may
// have closed it) and expires after kIdleTimeout.

#include <chrono>
#include <deque>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "config.h"
#include "cq/time.h"
#include "net.h"

namespace ca {

class UpstreamPool {
 public:
  static constexpr size_t kMaxIdlePerUpstream = 64;
  static constexpr std::chrono::seconds kIdleTimeout{15};

  explicit UpstreamPool(const Config& config) : config_(config) {}
  // Resolves every configured upstream.
  std::expected<void, std::string> resolve();
  // Resolves one upstream (tests, or upstreams outside the config).
  std::expected<void, std::string> resolve(const Upstream& u);

  // The route's upstreams starting at the next one in round-robin order.
  std::vector<const Upstream*> order(const ProxyRoute& route);
  const std::vector<net::Address>& addresses(const Upstream& u) const;

  // A live idle connection to `u`, if one is pooled.
  std::optional<net::Socket> take(const Upstream& u, cq::Instant now);
  // Returns a connection that finished a response cleanly and may be reused.
  void put(const Upstream& u, net::Socket s, cq::Instant now);
  void on_tick(cq::Instant now);
  size_t idle() const;

  // Connection limits (pooled FastCGI): every open connection to `u`, busy
  // or idle, holds a slot. try_open() takes one for a new connection;
  // closed() gives it back when a counted connection closes. Idle
  // connections that expire or die give theirs back too.
  bool try_open(const Upstream& u, size_t limit);
  void closed(const Upstream& u);
  size_t open(const Upstream& u) const;
  // Calls `wake` once a slot or an idle connection may be available.
  using WaitId = uint64_t;
  WaitId wait(const Upstream& u, std::function<void()> wake);
  void cancel_wait(WaitId id);

 private:
  struct Idle {
    net::Socket sock;
    cq::Instant since;
  };
  struct Entry {
    std::vector<net::Address> addrs;
    std::deque<Idle> idle;  // most recently used at the back
    bool counted = false;
    size_t open = 0;
    std::deque<std::pair<WaitId, std::function<void()>>> waiters;
  };
  // An idle connection was dropped.
  void dropped(Entry& e);
  void wake_one(Entry& e);

  const Config& config_;
  std::unordered_map<const Upstream*, Entry> entries_;
  std::unordered_map<const ProxyRoute*, size_t> next_;
  WaitId next_wait_ = 1;
};

}  // namespace ca
