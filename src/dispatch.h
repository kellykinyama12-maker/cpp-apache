#pragma once

// Multicore HTTP/3: which worker owns a datagram, and the bounded queues
// that carry datagrams between workers.
//
// cpp-quiche issues one server connection ID per connection (the SCID
// chosen in H3Listener::accept), so the owner is encoded in its first byte:
// bit 7 is the worker generation's parity (a reload starts the next
// generation while the previous one drains) and the low 7 bits modulo the
// worker count are the worker. Packets that start a connection (Initial,
// 0-RTT) carry a client-chosen DCID instead; they go to the current
// generation, to the worker the kernel picked (Linux SO_REUSEPORT, stable
// per 4-tuple) or to a hash of the peer address (the Windows dispatcher).
// Every later packet of the connection names its owner, so a client whose
// address changes (NAT rebinding), and a connection that outlives a reload,
// still reach it.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "net.h"

namespace ca {

inline constexpr size_t kCidLen = 8;

// A worker: its generation's parity (0 or 1) and its index.
struct Owner {
  unsigned gen = 0;
  unsigned worker = 0;
  bool operator==(const Owner&) const = default;
};

// The owner named by a datagram's connection ID, or nullopt for a datagram
// that may start a new connection (or is not QUIC at all).
std::optional<Owner> datagram_owner(std::span<const uint8_t> dgram, unsigned workers) noexcept;

// A random server connection ID that routes to `owner`.
bool make_server_cid(std::span<uint8_t, kCidLen> cid, Owner owner, unsigned workers) noexcept;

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

// Every worker slot (two generations of `workers`) with its inbox, which
// lives as long as the router, and which generation takes new connections.
// Thread-safe: workers and the dispatcher route through it while the
// supervisor starts and retires generations.
class Router {
 public:
  explicit Router(unsigned workers);
  std::expected<void, std::string> open();
  unsigned workers() const noexcept { return workers_; }

  Inbox& inbox(Owner o) noexcept { return *slot(o).inbox; }
  // The inbox of a running worker, or null if that slot has none.
  Inbox* find(Owner o) noexcept {
    Slot& s = slot(o);
    return s.active.load(std::memory_order_acquire) ? s.inbox.get() : nullptr;
  }
  void set_active(Owner o, bool active) noexcept { slot(o).active.store(active, std::memory_order_release); }

  // The parity of the generation that accepts new connections.
  unsigned current() const noexcept { return current_.load(std::memory_order_acquire); }
  void set_current(unsigned gen) noexcept { current_.store(gen & 1, std::memory_order_release); }

 private:
  struct Slot {
    std::unique_ptr<Inbox> inbox = std::make_unique<Inbox>();
    std::atomic<bool> active{false};
  };
  Slot& slot(Owner o) noexcept { return slots_[o.gen & 1][o.worker]; }

  unsigned workers_;
  std::array<std::unique_ptr<Slot[]>, 2> slots_;
  std::atomic<unsigned> current_{0};
};

}  // namespace ca
