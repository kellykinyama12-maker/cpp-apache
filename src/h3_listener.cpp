#include "h3_listener.h"

#include <algorithm>
#include <charconv>
#include <cstring>

#ifdef __linux__
#include <cerrno>
#include <netinet/udp.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#endif

#include "cq/crypto/crypto.h"
#include "cq/wire/packet.h"
#include "router.h"

namespace ca {

namespace {

constexpr size_t kMaxDatagram = 1472;  // 1500-byte MTU less IPv4 and UDP headers
// Datagrams per recvmmsg/sendmmsg call; connections are served after each
// received batch, so one burst of ACKs yields one round of sends.
constexpr size_t kBatch = 32;
// One datagram per slot; larger than kMaxDatagram so oversized ones are
// detected (MSG_TRUNC / WSAEMSGSIZE) rather than cut.
constexpr size_t kSlot = 2048;
// Datagrams built per flush, and per GSO buffer (the kernel allows 64).
constexpr size_t kMaxFlush = 64;
constexpr size_t kMaxGsoSegments = 64;
// A drained connection closes this long after its last response is
// acknowledged: closing at once makes Chromium drop responses it has
// received but not consumed (see cpp-quiche cq_server).
constexpr cq::Duration kLinger = std::chrono::milliseconds(500);

std::string cid_key(cq::Bytes cid) { return std::string(cid.begin(), cid.end()); }

bool connection_specific(std::string_view name) {
  // RFC 9114 section 4.2: not allowed in HTTP/3 messages.
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
         name == "transfer-encoding" || name == "upgrade";
}

}  // namespace

struct H3Listener::Stream {
  std::unique_ptr<H3Exchange> ex;
  std::unique_ptr<Handler> handler;
};

struct H3Listener::Session {
  cq::Connection conn;
  sockaddr_storage peer{};
  net::socklen_type peer_len = 0;
  std::string peer_text;
  std::vector<std::string> cids;
  std::unique_ptr<cq::h3::ServerConnection> h3;
  std::map<uint64_t, Stream> streams;
  uint64_t request_count = 0;
  std::optional<Instant> drained_at;
  std::weak_ptr<Session> self;
  bool woken = false;
  bool dirty = false;  // received datagrams since the last serve/flush
};

class H3Listener::H3Exchange : public Exchange {
 public:
  H3Exchange(H3Listener& l, Session& s, uint64_t id, const Config& config)
      : l_(l), s_(s), id_(id), config_(config) {}

  Result<size_t> read_body(MutBytes out) override {
    if (cancelled_) return std::unexpected(Error::StreamReset);
    auto n = s_.h3->recv_body(id_, out);
    if (!n) {
      if (n.error() == Error::Done) return size_t{0};
      return std::unexpected(n.error());
    }
    return *n;
  }
  bool body_complete() const override { return finished_; }

  Status send_head(int status, const Headers& headers, bool end) override {
    // Views of the handler's fields: QPACK encodes them without copies.
    char code[4];
    const auto c = std::to_chars(code, code + sizeof(code), status);
    std::string date;
    // Reused per thread: send_response encodes the views before returning.
    thread_local std::vector<cq::h3::HeaderRef> h;
    h.clear();
    h.reserve(headers.size() + 3);
    h.push_back({":status", std::string_view(code, static_cast<size_t>(c.ptr - code))});
    for (const auto& [name, value] : headers) {
      if (!connection_specific(name)) h.push_back({name, value});
    }
    if (!headers.contains("date")) {
      date = http_date(std::chrono::system_clock::now());
      h.push_back({"date", date});
    }
    if (!headers.contains("server")) h.push_back({"server", config_.server_software});
    status_ = status;
    return s_.h3->send_response(id_, std::span<const cq::h3::HeaderRef>(h), end);
  }

  Result<size_t> send_body(Bytes data, bool end) override {
    if (cancelled_) return std::unexpected(Error::StreamReset);
    auto n = s_.h3->send_body(id_, data, end);
    if (n) body_bytes_ += *n;
    return n;
  }

  void abort() override {
    cancelled_ = true;
    (void)s_.conn.stream_reset(id_, cq::h3::code::kInternalError);
    (void)s_.conn.stream_stop_sending(id_, cq::h3::code::kInternalError);
  }
  bool cancelled() const override { return cancelled_ || s_.conn.closed(); }
  void wake() override {
    if (s_.woken) return;
    s_.woken = true;
    l_.woken_.push_back(s_.self);
  }

  bool finished_ = false;
  bool cancelled_ = false;

 private:
  H3Listener& l_;
  Session& s_;
  uint64_t id_;
  const Config& config_;
};

H3Listener::H3Listener(const Config& config, const cq::tls::ServerConfig& tls, AccessLog& access_log,
                       Services& services, H3Ingress ingress)
    : config_(config), tls_(tls), access_log_(access_log), services_(services), ingress_(std::move(ingress)),
      inbox_(&ingress_.router->inbox(ingress_.self)), outgoing_(2 * ingress_.router->workers()),
      rx_(kBatch * kSlot), tx_(kMaxFlush * kMaxDatagram), rx_from_(kBatch), tx_len_(kMaxFlush) {
  params_.initial_max_data = 16 << 20;
  params_.initial_max_stream_data_bidi_local = 1 << 20;
  params_.initial_max_stream_data_bidi_remote = 1 << 20;
  params_.initial_max_stream_data_uni = 1 << 20;
  params_.initial_max_streams_bidi = 100;
  // Control and QPACK streams, plus room for extensions (read and discarded).
  params_.initial_max_streams_uni = 16;
  params_.max_idle_timeout = static_cast<uint64_t>(config.idle_timeout_seconds) * 1000;
  // Datagrams larger than an Ethernet MTU are never needed, and a bound lets
  // the receive path use fixed slots.
  params_.max_udp_payload_size = kMaxDatagram;
}

H3Listener::~H3Listener() = default;

size_t H3Listener::connections() const { return unique_sessions().size(); }

std::vector<std::shared_ptr<H3Listener::Session>> H3Listener::unique_sessions() const {
  std::vector<std::shared_ptr<Session>> out;
  for (const auto& [k, s] : sessions_) {
    if (std::find(out.begin(), out.end(), s) == out.end()) out.push_back(s);
  }
  return out;
}

void H3Listener::on_readable(Instant now) {
  if (!ingress_.reads_socket) return;
  // Bounded so timers and other sockets get a turn.
  for (int round = 0; round < 8; ++round) {
    size_t got = 0;
#ifdef __linux__
    std::array<mmsghdr, kBatch> msgs{};
    std::array<iovec, kBatch> iov{};
    for (size_t i = 0; i < kBatch; ++i) {
      iov[i] = {rx_.data() + i * kSlot, kSlot};
      msgs[i].msg_hdr.msg_iov = &iov[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
      msgs[i].msg_hdr.msg_name = &rx_from_[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
    }
    const int n = recvmmsg(ingress_.socket->get(), msgs.data(), kBatch, MSG_DONTWAIT, nullptr);
    if (n < 0) {
      const int err = net::last_error();
      if (!net::would_block(err)) log_warn("udp recvmmsg: {}", net::error_text(err));
    }
    for (int i = 0; i < n; ++i) {
      if (msgs[i].msg_len == 0 || (msgs[i].msg_hdr.msg_flags & MSG_TRUNC)) continue;  // larger than we allow
      on_received(cq::MutBytes(rx_.data() + static_cast<size_t>(i) * kSlot, msgs[i].msg_len), rx_from_[i],
                  static_cast<net::socklen_type>(msgs[i].msg_hdr.msg_namelen), now);
    }
    got = n > 0 ? static_cast<size_t>(n) : 0;
#else
    for (; got < kBatch; ++got) {
      sockaddr_storage from{};
      net::socklen_type from_len = sizeof(from);
      const auto n = recvfrom(ingress_.socket->get(), reinterpret_cast<char*>(rx_.data()), static_cast<int>(kSlot),
                              0, reinterpret_cast<sockaddr*>(&from), &from_len);
      if (n < 0) {
        const int err = net::last_error();
        // WSAEMSGSIZE: larger than we allow; dropped.
        if (err == WSAEMSGSIZE) continue;
        if (!net::would_block(err)) log_warn("udp recvfrom: {}", net::error_text(err));
        break;
      }
      if (n == 0) continue;
      on_received(cq::MutBytes(rx_.data(), static_cast<size_t>(n)), from, from_len, now);
    }
#endif
    notify_forwarded();
    serve_dirty(now);
    if (got < kBatch) return;
  }
}

std::optional<Owner> H3Listener::forward_to(cq::Bytes dgram) const {
  Router& r = *ingress_.router;
  if (const auto owner = datagram_owner(dgram, r.workers())) {
    // Another worker's connection (its client's address changed, so the
    // kernel picked another socket, or it predates a reload). A slot with
    // no worker is a connection that is gone: dropped here.
    if (*owner != ingress_.self && r.find(*owner)) return owner;
    return std::nullopt;
  }
  // A new connection reaching a generation that is handing over.
  if (stopping_ && handoff_) {
    const Owner next{r.current(), ingress_.self.worker};
    if (next != ingress_.self && r.find(next)) return next;
  }
  return std::nullopt;
}

void H3Listener::on_received(cq::MutBytes dgram, const sockaddr_storage& from, net::socklen_type from_len,
                             Instant now) {
  if (const auto to = forward_to(dgram)) {
    outgoing_[to->gen * ingress_.router->workers() + to->worker].add(dgram, from, from_len);
    ++stats_.forwarded;
    return;
  }
  on_datagram(dgram, from, from_len, now);
}

void H3Listener::notify_forwarded() {
  const unsigned n = ingress_.router->workers();
  for (size_t slot = 0; slot < outgoing_.size(); ++slot) {
    if (outgoing_[slot].empty()) continue;
    Inbox& to = ingress_.router->inbox(Owner{static_cast<unsigned>(slot / n), static_cast<unsigned>(slot % n)});
    to.push(outgoing_[slot]);
    to.notify();
  }
}

void H3Listener::serve_dirty(Instant now) {
  // Serve and flush every connection the batch touched.
  std::vector<std::shared_ptr<Session>> touched;
  touched.swap(dirty_);
  for (const auto& s : touched) {
    s->dirty = false;
    serve(*s, now);
    flush(s, now);
  }
}

void H3Listener::on_inbox(Instant now) {
  inbox_->take(inbound_);
  // Routed here by owner or by the dispatcher; a new connection that
  // reached a generation handing over moves on to the current one.
  for (const auto& i : inbound_.items) on_received(inbound_.data(i), i.from, i.from_len, now);
  notify_forwarded();
  serve_dirty(now);
}

void H3Listener::on_datagram(cq::MutBytes dgram, const sockaddr_storage& from, net::socklen_type from_len,
                             Instant now) {
  auto header = cq::wire::parse_header(dgram, kCidLen);
  if (!header) {
    if (header.error() == Error::InvalidVersion) send_version_negotiation(dgram, from, from_len);
    return;
  }
  if (header->type != cq::wire::PacketType::Short && !cq::version_is_supported(header->version)) {
    send_version_negotiation(dgram, from, from_len);
    return;
  }
  std::shared_ptr<Session> s;
  if (auto it = sessions_.find(cid_key(header->dcid.bytes())); it != sessions_.end()) {
    s = it->second;
  } else if (header->type == cq::wire::PacketType::Initial && dgram.size() >= 1200 && !stopping_) {
    s = accept(*header, from, from_len);
    if (!s) return;
  } else {
    return;
  }
  s->peer = from;
  s->peer_len = from_len;
  auto r = s->conn.recv(dgram, now);
  if (!r && r.error() != Error::Done && r.error() != Error::CryptoFail) {
    log_warn("quic {}: {} (close code 0x{:x})", s->peer_text, cq::to_string(r.error()),
             s->conn.local_close_code().value_or(0));
  }
  if (!s->dirty) {
    s->dirty = true;
    dirty_.push_back(s);
  }
}

std::shared_ptr<H3Listener::Session> H3Listener::accept(const cq::wire::Header& h, const sockaddr_storage& from,
                                                        net::socklen_type from_len) {
  std::array<uint8_t, kCidLen> scid{};
  if (!make_server_cid(scid, ingress_.self, ingress_.router->workers())) return nullptr;
  auto conn = cq::Connection::accept(h.version, h.dcid.bytes(), scid, tls_, params_);
  if (!conn) {
    log_warn("quic accept failed: {}", cq::to_string(conn.error()));
    return nullptr;
  }
  // Path MTU discovery up to an Ethernet path: 1500 bytes less the IP and
  // UDP headers (IPv4 here, including IPv4-mapped peers on "::"; IPv6 has a
  // 40-byte header).
  bool v6 = from.ss_family == AF_INET6;
  if (v6) v6 = !IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6&>(from).sin6_addr);
  conn->enable_pmtud(v6 ? 1452 : kMaxDatagram);
  auto s = std::make_shared<Session>(Session{std::move(*conn), from, from_len, net::address_text(from), {}, nullptr,
                                             {}, 0, std::nullopt, {}, false, false});
  s->self = s;
  s->cids = {cid_key(scid), cid_key(h.dcid.bytes())};
  for (const auto& k : s->cids) sessions_[k] = s;
  ++stats_.accepted;
  return s;
}

void H3Listener::start_request(Session& s, cq::h3::Event& ev) {
  auto ex = std::make_unique<H3Exchange>(*this, s, ev.stream_id, config_);
  Request& r = ex->request();
  r.protocol = "HTTP/3";
  r.peer = s.peer_text;
  r.peer_port = net::address_port(s.peer);
  for (auto& [name, value] : ev.headers) {
    if (name == ":method") r.method = value;
    else if (name == ":scheme") r.scheme = value;
    else if (name == ":authority") r.authority = value;
    else if (name == ":path") r.target = value;
    else if (!name.starts_with(':')) r.headers.add(name, value);
  }
  if (r.authority.empty()) {
    if (auto host = r.headers.get("host")) r.authority = std::string(*host);
  }
  if (auto t = parse_target(r.target)) {
    r.path = std::move(t->path);
    r.raw_path = std::move(t->raw_path);
    r.query = std::move(t->query);
  }
  Stream st;
  st.handler = route(config_, services_, *ex);
  st.ex = std::move(ex);
  s.streams.emplace(ev.stream_id, std::move(st));
}

void H3Listener::resume_all(Session& s) {
  for (auto it = s.streams.begin(); it != s.streams.end();) {
    Stream& st = it->second;
    if (!st.handler->resume()) {
      ++it;
      continue;
    }
    // A response that is complete while the request body is still arriving:
    // stop reading it (RFC 9114 section 4.1.1).
    if (!st.ex->body_complete() && !st.ex->cancelled()) {
      (void)s.conn.stream_stop_sending(it->first, cq::h3::code::kNoError);
    }
    access_log_.write(AccessEntry{&st.ex->request(), st.ex->status(), st.ex->body_bytes_sent(),
                                  std::chrono::system_clock::now()});
    it = s.streams.erase(it);
  }
}

void H3Listener::serve(Session& s, Instant now) {
  if (!s.conn.handshake_confirmed()) {
    if (stopping_) s.conn.close(0x00, false);  // NO_ERROR
    return;
  }
  if (!s.h3) s.h3 = std::make_unique<cq::h3::ServerConnection>(s.conn);
  if (!s.h3->process()) {
    if (!s.conn.closed()) log_warn("h3 {}: connection error 0x{:x}", s.peer_text, s.h3->close_code().value_or(0));
    for (auto& [id, st] : s.streams) st.ex->cancelled_ = true;
    resume_all(s);
    return;
  }
  bool want_goaway = stopping_;
  // Handlers read request bodies in resume(), and reading the last bytes
  // of a DATA frame can raise Finished or Reset; those must reach the
  // exchanges now, or a handler waits for a body end it already read and
  // nothing may wake the connection again (the client is waiting too).
  for (int round = 0; round < 8; ++round) {
    bool any = false;
    while (auto ev = s.h3->poll()) {
      any = true;
      auto it = s.streams.find(ev->stream_id);
      switch (ev->type) {
        case cq::h3::Event::Type::Headers:
          if (ev->trailers) break;  // not used by the handlers yet
          start_request(s, *ev);
          if (config_.max_requests && ++s.request_count >= config_.max_requests) want_goaway = true;
          break;
        case cq::h3::Event::Type::Data: break;  // handlers read in resume()
        case cq::h3::Event::Type::Finished:
          if (it != s.streams.end()) it->second.ex->finished_ = true;
          break;
        case cq::h3::Event::Type::Reset:
          if (it != s.streams.end()) it->second.ex->cancelled_ = true;
          break;
        case cq::h3::Event::Type::GoAway: want_goaway = true; break;
      }
    }
    if (round > 0 && !any) break;
    resume_all(s);
  }
  if (want_goaway && !s.h3->goaway_id() && s.h3->goaway()) {
    log_info("h3 {}: GOAWAY {}", s.peer_text, *s.h3->goaway_id());
  }
  (void)s.h3->process();
  if (s.h3->drained() && s.streams.empty()) {
    if (!s.drained_at) s.drained_at = now;
    if (now - *s.drained_at >= kLinger) s.h3->close();
  }
}

void H3Listener::flush(const std::shared_ptr<Session>& s, Instant now) {
  // Up to kMaxFlush datagrams per call, packed back to back in tx_. A failed
  // send is a lost packet; QUIC recovery resends.
  size_t n = 0, off = 0;
  for (; n < kMaxFlush; ++n) {
    auto len = s->conn.send(cq::MutBytes(tx_.data() + off, kMaxDatagram), now);
    if (!len) break;
    tx_len_[n] = *len;
    off += *len;
  }
  if (n > 0) send_datagrams(*s, n);
  if (s->conn.closed()) remove(s);
}

void H3Listener::send_datagrams(const Session& s, size_t n) {
#ifdef __linux__
  // Each message is a run of equal-size datagrams (the last may be shorter)
  // sent as one UDP GSO buffer: the kernel splits it, so the stack is
  // traversed once per run instead of once per datagram.
  std::array<mmsghdr, kMaxFlush> msgs{};
  std::array<iovec, kMaxFlush> iov{};
  std::array<std::array<char, CMSG_SPACE(sizeof(uint16_t))>, kMaxFlush> ctrl{};
  size_t m = 0, off = 0;
  for (size_t i = 0; i < n;) {
    const size_t seg = tx_len_[i];
    size_t j = i + 1, bytes = seg;
    if (gso_) {
      while (j < n && tx_len_[j] == seg && j - i < kMaxGsoSegments && bytes + seg <= 65000) {
        bytes += tx_len_[j++];
      }
      // A shorter datagram may end the run.
      if (j < n && tx_len_[j] < seg && j - i < kMaxGsoSegments && bytes + tx_len_[j] <= 65000) bytes += tx_len_[j++];
    }
    mmsghdr& h = msgs[m];
    iov[m] = {tx_.data() + off, bytes};
    h.msg_hdr.msg_iov = &iov[m];
    h.msg_hdr.msg_iovlen = 1;
    h.msg_hdr.msg_name = const_cast<sockaddr_storage*>(&s.peer);
    h.msg_hdr.msg_namelen = static_cast<socklen_t>(s.peer_len);
    if (j - i > 1) {
      h.msg_hdr.msg_control = ctrl[m].data();
      h.msg_hdr.msg_controllen = ctrl[m].size();
      cmsghdr* c = CMSG_FIRSTHDR(&h.msg_hdr);
      c->cmsg_level = SOL_UDP;
      c->cmsg_type = UDP_SEGMENT;
      c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
      const uint16_t size = static_cast<uint16_t>(seg);
      std::memcpy(CMSG_DATA(c), &size, sizeof(size));
    }
    ++m;
    off += bytes;
    i = j;
  }
  for (size_t sent = 0; sent < m;) {
    const int r = sendmmsg(ingress_.socket->get(), msgs.data() + sent, static_cast<unsigned>(m - sent), MSG_DONTWAIT);
    if (r > 0) {
      sent += static_cast<size_t>(r);
      continue;
    }
    if (errno == EMSGSIZE) {
      // Larger than the interface MTU (a PMTU probe): this one is lost.
      ++sent;
      continue;
    }
    if (errno == EIO && gso_ && sent == 0) {
      // No checksum offload for GSO on this device: plain datagrams from now on.
      log_warn("udp: GSO not supported here, sending datagrams one by one");
      gso_ = false;
      send_datagrams(s, n);
    }
    break;  // EAGAIN and other errors: the rest are lost
  }
#else
  size_t off = 0;
  for (size_t i = 0; i < n; ++i) {
    sendto(ingress_.socket->get(), reinterpret_cast<const char*>(tx_.data() + off), static_cast<int>(tx_len_[i]), 0,
           reinterpret_cast<const sockaddr*>(&s.peer), s.peer_len);
    off += tx_len_[i];
  }
#endif
}

void H3Listener::remove(const std::shared_ptr<Session>& s) {
  for (auto& [id, st] : s->streams) st.ex->cancelled_ = true;
  resume_all(*s);
  for (const auto& k : s->cids) sessions_.erase(k);
}

void H3Listener::on_tick(Instant now) {
  for (const auto& s : unique_sessions()) {
    bool due = false;
    if (const auto t = s->conn.next_timeout(); t && *t <= now) {
      s->conn.on_timeout(now);
      due = true;
    }
    // Drained connections close after the linger; nothing else wakes them.
    if (s->drained_at && now - *s->drained_at >= kLinger && s->h3 && !s->conn.closed()) {
      s->h3->close();
      due = true;
    }
    if (due) {
      serve(*s, now);
      flush(s, now);
    }
  }
}

void H3Listener::run_woken(Instant now) {
  if (woken_.empty()) return;
  std::vector<std::weak_ptr<Session>> batch;
  batch.swap(woken_);
  for (const auto& w : batch) {
    auto s = w.lock();
    if (!s) continue;
    s->woken = false;
    if (s->conn.closed()) continue;
    serve(*s, now);
    flush(s, now);
  }
}

std::optional<Instant> H3Listener::next_timeout() const {
  std::optional<Instant> next;
  for (const auto& [k, s] : sessions_) {
    if (const auto t = s->conn.next_timeout(); t && (!next || *t < *next)) next = t;
  }
  return next;
}

void H3Listener::begin_shutdown(Instant now, bool handoff) {
  stopping_ = true;
  handoff_ = handoff;
  // The next generation reads the socket from now on.
  if (handoff) ingress_.reads_socket = false;
  for (const auto& s : unique_sessions()) {
    serve(*s, now);
    flush(s, now);
  }
}

void H3Listener::send_version_negotiation(cq::Bytes dgram, const sockaddr_storage& from,
                                          net::socklen_type from_len) {
  // Only for datagrams that could be an Initial (RFC 9000 section 6.1).
  if (dgram.size() < 1200 || (dgram[0] & 0x80) == 0) return;
  const size_t dcid_len = dgram[5];
  if (6 + dcid_len >= dgram.size()) return;
  const size_t scid_len = dgram[6 + dcid_len];
  if (7 + dcid_len + scid_len > dgram.size()) return;
  const cq::Bytes dcid = dgram.subspan(6, dcid_len);
  const cq::Bytes scid = dgram.subspan(7 + dcid_len, scid_len);
  const uint32_t versions[] = {cq::kVersion1, cq::kVersion2};
  std::array<uint8_t, 600> out{};
  if (auto n = cq::wire::write_version_negotiation(scid, dcid, versions, 0x40, out)) {
    sendto(ingress_.socket->get(), reinterpret_cast<const char*>(out.data()), static_cast<int>(*n), 0,
           reinterpret_cast<const sockaddr*>(&from), from_len);
  }
}

}  // namespace ca
