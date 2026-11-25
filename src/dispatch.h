#pragma once

// Multicore HTTP/3: which worker owns a datagram, and the bounded queues
// that carry datagrams between workers.
//
// cpp-quiche issues one server connection ID per connection (the SCID
// chosen in H3Listener::accept), so the owning worker is encoded in its
// first byte: worker = cid[0] % workers. Packets that start a connection
// (Initial, 0-RTT) carry a client-chosen DCID instead; they go to the worker
// the kernel picked (Linux SO_REUSEPORT, stable per 4-tuple) or to a hash of
// the peer address (the Windows dispatcher). Either way every later packet
// of the connection names its owner, so a client whose address changes (NAT
// rebinding) still reaches it.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "net.h"

namespace ca {

inline constexpr size_t kCidLen = 8;

// The worker that owns the connection a datagram belongs to, or nullopt for
// a datagram that may start a new connection (or is not QUIC at all): those
// are handled where they arrive, or routed by peer address.
std::optional<unsigned> datagram_owner(std::span<const uint8_t> dgram, unsigned workers) noexcept;

// A random server connection ID that routes to `worker`.
bool make_server_cid(std::span<uint8_t, kCidLen> cid, unsigned worker, unsigned workers) noexcept;

// The worker for a new connection from `peer` (stable per address and port).
unsigned peer_worker(const sockaddr_storage& peer, unsigned workers) noexcept;

// A pollable wake-up: an eventfd on Linux, a loopback UDP socket elsewhere.
class Waker {
 public:
  Waker() = default;
  ~Waker();
  Waker(const Waker&) = delete;
  Waker& operator=(const Waker&) = delete;
  std::expected<void, std::string> open();
  net::socket_t fd() const noexcept { return fd_; }
  void signal() noexcept;
  void drain() noexcept;

 private:
  net::socket_t fd_ = net::kInvalid;
};

// Datagrams with their sender addresses, packed back to back.
struct DatagramBatch {
  struct Item {
    size_t offset = 0;
    size_t size = 0;
    sockaddr_storage from{};
    net::socklen_type from_len = 0;
  };
  std::vector<uint8_t> bytes;
  std::vector<Item> items;

  void add(std::span<const uint8_t> d, const sockaddr_storage& from, net::socklen_type from_len);
  std::span<uint8_t> data(const Item& i) noexcept { return {bytes.data() + i.offset, i.size}; }
  bool empty() const noexcept { return items.empty(); }
  void clear() noexcept {
    bytes.clear();
    items.clear();
  }
};

// A worker's queue of datagrams routed to it by other threads. Producers
// add a batch and notify(); the consumer polls fd() and calls take(). It is
// bounded like a socket buffer: datagrams beyond kCapacity are dropped (and
// counted), and QUIC recovers them as losses.
class Inbox {
 public:
  static constexpr size_t kCapacity = 8192;

  std::expected<void, std::string> open() { return waker_.open(); }
  net::socket_t fd() const noexcept { return waker_.fd(); }

  // Moves the datagrams out of `batch` (which is left empty).
  void push(DatagramBatch& batch);
  void notify() noexcept;
  // Replaces `out` with everything queued.
  void take(DatagramBatch& out);
  uint64_t received() const noexcept { return received_.load(std::memory_order_relaxed); }
  uint64_t dropped() const noexcept { return dropped_.load(std::memory_order_relaxed); }

 private:
  std::mutex mu_;
  DatagramBatch queue_;
  std::atomic<bool> signalled_{false};
  std::atomic<uint64_t> received_{0}, dropped_{0};
  Waker waker_;
};

}  // namespace ca
