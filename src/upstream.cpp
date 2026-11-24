#include "upstream.h"

namespace ca {

namespace {

// The upstream has not closed (or written to) an idle connection.
bool alive(net::socket_t s) {
  char c = 0;
  const auto n = recv(s, &c, 1, MSG_PEEK);
  // Data on an idle connection is a protocol error; 0 is EOF.
  return n < 0 && net::would_block(net::last_error());
}

}  // namespace

std::expected<void, std::string> UpstreamPool::resolve() {
  for (const auto& route : config_.proxy_routes) {
    for (const auto& u : route.upstreams) {
      if (auto r = resolve(u); !r) return r;
    }
  }
  return {};
}

std::expected<void, std::string> UpstreamPool::resolve(const Upstream& u) {
  auto addrs = net::resolve_tcp(u.host, u.port);
  if (!addrs) return std::unexpected("upstream " + u.text + ": " + addrs.error());
  entries_[&u].addrs = std::move(*addrs);
  return {};
}

std::vector<const Upstream*> UpstreamPool::order(const ProxyRoute& route) {
  std::vector<const Upstream*> out;
  const size_t n = route.upstreams.size();
  if (n == 0) return out;
  size_t& next = next_[&route];
  const size_t first = next % n;
  next = first + 1;
  for (size_t i = 0; i < n; ++i) out.push_back(&route.upstreams[(first + i) % n]);
  return out;
}

const std::vector<net::Address>& UpstreamPool::addresses(const Upstream& u) const {
  static const std::vector<net::Address> none;
  auto it = entries_.find(&u);
  return it == entries_.end() ? none : it->second.addrs;
}

std::optional<net::Socket> UpstreamPool::take(const Upstream& u, cq::Instant now) {
  auto it = entries_.find(&u);
  if (it == entries_.end()) return std::nullopt;
  auto& idle = it->second.idle;
  while (!idle.empty()) {
    Idle c = std::move(idle.back());
    idle.pop_back();
    if (now - c.since < kIdleTimeout && alive(c.sock.get())) return std::move(c.sock);
  }
  return std::nullopt;
}

void UpstreamPool::put(const Upstream& u, net::Socket s, cq::Instant now) {
  auto& idle = entries_[&u].idle;
  if (idle.size() >= kMaxIdlePerUpstream) idle.pop_front();
  idle.push_back(Idle{std::move(s), now});
}

void UpstreamPool::on_tick(cq::Instant now) {
  for (auto& [u, e] : entries_) {
    while (!e.idle.empty() && now - e.idle.front().since >= kIdleTimeout) e.idle.pop_front();
  }
}

size_t UpstreamPool::idle() const {
  size_t n = 0;
  for (const auto& [u, e] : entries_) n += e.idle.size();
  return n;
}

}  // namespace ca
