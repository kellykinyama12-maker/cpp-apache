#include "dispatch.h"

#include <cstring>

#ifdef __linux__
#include <sys/eventfd.h>
#endif

#include "cq/cid.h"
#include "cq/crypto/crypto.h"

namespace ca {

std::optional<Owner> datagram_owner(std::span<const uint8_t> d, unsigned workers) noexcept {
  if (d.empty() || workers == 0) return std::nullopt;
  auto owner = [&](uint8_t b) { return Owner{static_cast<unsigned>(b >> 7), (b & 0x7fu) % workers}; };
  if ((d[0] & 0x80) == 0) {
    // Short header: the DCID (ours, kCidLen bytes) follows the first byte.
    if (d.size() < 1 + kCidLen) return std::nullopt;
    return owner(d[1]);
  }
  if (d.size() < 7) return std::nullopt;
  const uint32_t version = (uint32_t{d[1]} << 24) | (uint32_t{d[2]} << 16) | (uint32_t{d[3]} << 8) | d[4];
  const unsigned type = (d[0] >> 4) & 0x03;
  // Only Handshake packets name our CID; Initial and 0-RTT may carry the
  // client's choice, and other versions get Version Negotiation locally.
  const bool handshake = (version == cq::kVersion1 && type == 2) || (version == cq::kVersion2 && type == 3);
  if (!handshake || d[5] != kCidLen || d.size() < 6 + kCidLen) return std::nullopt;
  return owner(d[6]);
}

bool make_server_cid(std::span<uint8_t, kCidLen> cid, Owner o, unsigned workers) noexcept {
  if (!cq::crypto::random_bytes(cid)) return false;
  // Low 7 bits: worker + k * workers for a random k, so they stay close to
  // uniform; bit 7: the generation.
  const unsigned slots = 128 / workers;
  cid[0] = static_cast<uint8_t>(((o.gen & 1) << 7) | (o.worker + (cid[0] % slots) * workers));
  return true;
}

unsigned peer_worker(const sockaddr_storage& peer, unsigned workers) noexcept {
  if (workers <= 1) return 0;
  const uint8_t* p = nullptr;
  size_t n = 0;
  uint16_t port = 0;
  if (peer.ss_family == AF_INET) {
    const auto& a = reinterpret_cast<const sockaddr_in&>(peer);
    p = reinterpret_cast<const uint8_t*>(&a.sin_addr);
    n = sizeof(a.sin_addr);
    port = a.sin_port;
  } else if (peer.ss_family == AF_INET6) {
    const auto& a = reinterpret_cast<const sockaddr_in6&>(peer);
    p = reinterpret_cast<const uint8_t*>(&a.sin6_addr);
    n = sizeof(a.sin6_addr);
    port = a.sin6_port;
  }
  uint32_t h = 2166136261u;  // FNV-1a
  auto mix = [&](uint8_t b) { h = (h ^ b) * 16777619u; };
  for (size_t i = 0; i < n; ++i) mix(p[i]);
  mix(static_cast<uint8_t>(port));
  mix(static_cast<uint8_t>(port >> 8));
  return h % workers;
}

Waker::~Waker() {
  if (fd_ == net::kInvalid) return;
#ifdef _WIN32
  closesocket(fd_);
#else
  close(fd_);
#endif
}

std::expected<void, std::string> Waker::open() {
#ifdef __linux__
  fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (fd_ < 0) {
    fd_ = net::kInvalid;
    return std::unexpected("eventfd: " + net::error_text(net::last_error()));
  }
  return {};
#else
  // A UDP socket connected to itself on loopback.
  net::Socket s(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  if (!s.valid()) return std::unexpected("waker socket: " + net::error_text(net::last_error()));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  net::socklen_type len = sizeof(a);
  if (::bind(s.get(), reinterpret_cast<const sockaddr*>(&a), len) != 0 ||
      getsockname(s.get(), reinterpret_cast<sockaddr*>(&a), &len) != 0 ||
      ::connect(s.get(), reinterpret_cast<const sockaddr*>(&a), len) != 0 || !net::set_nonblocking(s.get())) {
    return std::unexpected("waker socket: " + net::error_text(net::last_error()));
  }
  fd_ = s.release();
  return {};
#endif
}

void Waker::signal() noexcept {
#ifdef __linux__
  const uint64_t one = 1;
  [[maybe_unused]] const auto n = write(fd_, &one, sizeof(one));
#else
  const char b = 0;
  send(fd_, &b, 1, 0);
#endif
}

void Waker::drain() noexcept {
#ifdef __linux__
  uint64_t v;
  [[maybe_unused]] const auto n = read(fd_, &v, sizeof(v));
#else
  char buf[64];
  while (recv(fd_, buf, sizeof(buf), 0) > 0) {
  }
#endif
}

void DatagramBatch::add(std::span<const uint8_t> d, const sockaddr_storage& from, net::socklen_type from_len) {
  Item i;
  i.offset = bytes.size();
  i.size = d.size();
  i.from = from;
  i.from_len = from_len;
  bytes.insert(bytes.end(), d.begin(), d.end());
  items.push_back(i);
}

void Inbox::push(DatagramBatch& batch) {
  if (batch.empty()) return;
  const size_t n = batch.items.size();
  size_t dropped = 0;
  {
    std::lock_guard lock(mu_);
    if (queue_.empty()) {
      // Hand the batch's storage over instead of copying it.
      std::swap(queue_, batch);
      if (queue_.items.size() > kCapacity) {
        dropped = queue_.items.size() - kCapacity;
        queue_.items.resize(kCapacity);
      }
    } else {
      for (const auto& i : batch.items) {
        if (queue_.items.size() >= kCapacity) {
          ++dropped;
          continue;
        }
        queue_.add(std::span<const uint8_t>(batch.bytes.data() + i.offset, i.size), i.from, i.from_len);
      }
    }
  }
  received_.fetch_add(n - dropped, std::memory_order_relaxed);
  if (dropped) dropped_.fetch_add(dropped, std::memory_order_relaxed);
  batch.clear();
}

void Inbox::notify() noexcept {
  if (!signalled_.exchange(true, std::memory_order_acq_rel)) waker_.signal();
}

void Inbox::take(DatagramBatch& out) {
  // Clear the flag before taking, so a push after this take signals again.
  waker_.drain();
  signalled_.store(false, std::memory_order_release);
  out.clear();
  std::lock_guard lock(mu_);
  std::swap(out, queue_);
}

Router::Router(unsigned workers) : workers_(workers) {
  for (auto& g : slots_) g = std::make_unique<Slot[]>(workers);
}

std::expected<void, std::string> Router::open() {
  for (auto& g : slots_) {
    for (unsigned i = 0; i < workers_; ++i) {
      if (auto r = g[i].inbox->open(); !r) return r;
    }
  }
  return {};
}

}  // namespace ca
