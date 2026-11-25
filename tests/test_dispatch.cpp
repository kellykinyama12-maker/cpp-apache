#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <thread>
#include <vector>

#include "cq/cid.h"
#include "dispatch.h"

using namespace ca;

namespace {

const net::Init winsock;

using Cid = std::array<uint8_t, kCidLen>;

std::vector<uint8_t> short_packet(const Cid& dcid) {
  std::vector<uint8_t> p{0x40};
  p.insert(p.end(), dcid.begin(), dcid.end());
  p.resize(40, 0xaa);
  return p;
}

// A long-header packet with the given first byte and version.
std::vector<uint8_t> long_packet(uint8_t first, uint32_t version, const Cid& dcid) {
  std::vector<uint8_t> p{first, static_cast<uint8_t>(version >> 24), static_cast<uint8_t>(version >> 16),
                         static_cast<uint8_t>(version >> 8), static_cast<uint8_t>(version), kCidLen};
  p.insert(p.end(), dcid.begin(), dcid.end());
  p.push_back(0);  // empty SCID
  p.resize(1200, 0);
  return p;
}

sockaddr_storage v4(uint16_t port) {
  sockaddr_storage s{};
  auto& a = reinterpret_cast<sockaddr_in&>(s);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(0x7f000001);
  a.sin_port = htons(port);
  return s;
}

bool readable(net::socket_t fd) {
  net::pollfd_t p{};
  p.fd = fd;
  p.events = POLLIN;
  return net::poll(&p, 1, 0) == 1;
}

}  // namespace

TEST_CASE("Server CIDs route every packet type that carries them to their worker and generation", "[dispatch]") {
  for (unsigned workers : {1u, 2u, 3u, 4u, 7u, 16u, 64u}) {
    for (unsigned gen : {0u, 1u}) {
      for (unsigned w = 0; w < workers; ++w) {
        const Owner o{gen, w};
        Cid cid{};
        REQUIRE(make_server_cid(cid, o, workers));
        CHECK(datagram_owner(short_packet(cid), workers) == o);
        CHECK(datagram_owner(long_packet(0xe0, cq::kVersion1, cid), workers) == o);  // v1 Handshake
        CHECK(datagram_owner(long_packet(0xf0, cq::kVersion2, cid), workers) == o);  // v2 Handshake
      }
    }
  }
}

TEST_CASE("Packets that may start a connection are not routed by CID", "[dispatch]") {
  Cid cid{};
  REQUIRE(make_server_cid(cid, Owner{0, 1}, 4));
  CHECK_FALSE(datagram_owner(long_packet(0xc0, cq::kVersion1, cid), 4));  // v1 Initial
  CHECK_FALSE(datagram_owner(long_packet(0xd0, cq::kVersion1, cid), 4));  // v1 0-RTT
  CHECK_FALSE(datagram_owner(long_packet(0xd0, cq::kVersion2, cid), 4));  // v2 Initial
  CHECK_FALSE(datagram_owner(long_packet(0xe0, cq::kVersion2, cid), 4));  // v2 0-RTT
  CHECK_FALSE(datagram_owner(long_packet(0xe0, 0x1a2a3a4a, cid), 4));  // unknown version: VN locally
  const std::vector<uint8_t> runt{0x40, 1, 2};
  CHECK_FALSE(datagram_owner(runt, 4));
  CHECK_FALSE(datagram_owner({}, 4));
  // A Handshake packet whose DCID is not one of ours (wrong length).
  auto odd = long_packet(0xe0, cq::kVersion1, cid);
  odd[5] = 5;
  CHECK_FALSE(datagram_owner(odd, 4));
}

TEST_CASE("New connections spread by peer address, stably", "[dispatch]") {
  std::array<int, 4> per{};
  for (uint16_t port = 40000; port < 40400; ++port) {
    const unsigned w = peer_worker(v4(port), 4);
    REQUIRE(w < 4);
    CHECK(peer_worker(v4(port), 4) == w);
    ++per[w];
  }
  for (int n : per) CHECK(n > 50);
  CHECK(peer_worker(v4(1234), 1) == 0);
}

TEST_CASE("An inbox wakes its consumer, hands over datagrams in order, and is bounded", "[dispatch]") {
  Inbox inbox;
  REQUIRE(inbox.open());
  CHECK_FALSE(readable(inbox.fd()));
  DatagramBatch b;
  const std::vector<uint8_t> d1{1, 2, 3}, d2{4, 5};
  b.add(d1, v4(1), sizeof(sockaddr_in));
  b.add(d2, v4(2), sizeof(sockaddr_in));
  inbox.push(b);
  CHECK(b.empty());
  inbox.notify();
  CHECK(readable(inbox.fd()));
  DatagramBatch out;
  inbox.take(out);
  CHECK_FALSE(readable(inbox.fd()));
  REQUIRE(out.items.size() == 2);
  CHECK(std::vector<uint8_t>(out.data(out.items[0]).begin(), out.data(out.items[0]).end()) == d1);
  CHECK(std::vector<uint8_t>(out.data(out.items[1]).begin(), out.data(out.items[1]).end()) == d2);
  CHECK(net::address_port(out.items[1].from) == 2);

  for (size_t i = 0; i < Inbox::kCapacity + 10; ++i) b.add(d1, v4(1), sizeof(sockaddr_in));
  inbox.push(b);
  b.add(d2, v4(1), sizeof(sockaddr_in));
  inbox.push(b);  // full: dropped
  inbox.take(out);
  CHECK(out.items.size() == Inbox::kCapacity);
  CHECK(inbox.dropped() == 11);
  CHECK(inbox.received() == 2 + Inbox::kCapacity);
}

TEST_CASE("An inbox carries datagrams between threads without losing any", "[dispatch]") {
  Inbox inbox;
  REQUIRE(inbox.open());
  constexpr uint32_t kTotal = 20000;
  std::atomic<uint32_t> consumed{0};
  std::thread producer([&] {
    DatagramBatch b;
    for (uint32_t i = 0; i < kTotal; ++i) {
      const std::array<uint8_t, 4> d{static_cast<uint8_t>(i), static_cast<uint8_t>(i >> 8),
                                     static_cast<uint8_t>(i >> 16), 0};
      b.add(d, v4(1), sizeof(sockaddr_in));
      if (b.items.size() == 16) {
        inbox.push(b);
        inbox.notify();
        // Stay under the bound: the consumer may be slower.
        while (i + 1 - consumed.load() > Inbox::kCapacity / 2) std::this_thread::yield();
      }
    }
    inbox.push(b);
    inbox.notify();
  });
  uint32_t next = 0;
  DatagramBatch out;
  while (next < kTotal) {
    net::pollfd_t p{};
    p.fd = inbox.fd();
    p.events = POLLIN;
    net::poll(&p, 1, 1000);
    inbox.take(out);
    for (const auto& i : out.items) {
      const auto d = out.data(i);
      REQUIRE(d.size() == 4);
      REQUIRE((uint32_t{d[0]} | uint32_t{d[1]} << 8 | uint32_t{d[2]} << 16) == next);
      ++next;
    }
    consumed.store(next);
  }
  producer.join();
  CHECK(inbox.dropped() == 0);
}

TEST_CASE("The router knows which workers run and which generation takes new connections", "[dispatch]") {
  Router r(3);
  REQUIRE(r.open());
  CHECK(r.find(Owner{0, 2}) == nullptr);
  r.set_active(Owner{0, 2}, true);
  CHECK(r.find(Owner{0, 2}) == &r.inbox(Owner{0, 2}));
  CHECK(r.find(Owner{1, 2}) == nullptr);
  CHECK(&r.inbox(Owner{0, 2}) != &r.inbox(Owner{1, 2}));
  r.set_current(3);  // generation 3 has parity 1
  CHECK(r.current() == 1);
  r.set_active(Owner{0, 2}, false);
  CHECK(r.find(Owner{0, 2}) == nullptr);
}