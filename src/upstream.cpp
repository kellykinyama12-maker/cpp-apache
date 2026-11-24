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
  for (const auto& s : config_.scripts) {
    if (s.kind != ScriptMapping::Kind::FastCgi) continue;
    if (auto r = resolve(s.fastcgi); !r) return r;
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
    dropped(it->second);
  }
  return std::nullopt;
}

void UpstreamPool::put(const Upstream& u, net::Socket s, cq::Instant now) {
  auto& e = entries_[&u];
  if (e.idle.size() >= kMaxIdlePerUpstream) {
    e.idle.pop_front();
    dropped(e);
  }
  e.idle.push_back(Idle{std::move(s), now});
  wake_one(e);
}

void UpstreamPool::on_tick(cq::Instant now) {
  for (auto& [u, e] : entries_) {
    while (!e.idle.empty() && now - e.idle.front().since >= kIdleTimeout) {
      e.idle.pop_front();
      dropped(e);
    }
  }
}

void UpstreamPool::dropped(Entry& e) {
  if (!e.counted || e.open == 0) return;
  --e.open;
  wake_one(e);
}

void UpstreamPool::wake_one(Entry& e) {
  if (e.waiters.empty()) return;
  auto w = std::move(e.waiters.front());
  e.waiters.pop_front();
  w.second();
}

bool UpstreamPool::try_open(const Upstream& u, size_t limit) {
  auto& e = entries_[&u];
  e.counted = true;
  if (e.open >= limit) return false;
  ++e.open;
  return true;
}

void UpstreamPool::closed(const Upstream& u) {
  auto& e = entries_[&u];
  if (e.open > 0) --e.open;
  wake_one(e);
}

size_t UpstreamPool::open(const Upstream& u) const {
  auto it = entries_.find(&u);
  return it == entries_.end() ? 0 : it->second.open;
}

UpstreamPool::WaitId UpstreamPool::wait(const Upstream& u, std::function<void()> wake) {
  const WaitId id = next_wait_++;
  entries_[&u].waiters.emplace_back(id, std::move(wake));
  return id;
}

void UpstreamPool::cancel_wait(WaitId id) {
  for (auto& [u, e] : entries_) {
    std::erase_if(e.waiters, [&](const auto& w) { return w.first == id; });
  }
}

size_t UpstreamPool::idle() const {
  size_t n = 0;
  for (const auto& [u, e] : entries_) n += e.idle.size();
  return n;
}

}  // namespace ca
