#pragma once

// HTTP/3 over UDP on cpp-quiche: routes datagrams to connections by
// connection ID, runs cq::h3::ServerConnection on each, and turns request
// streams into Exchanges for the router's handlers. Also Version
// Negotiation, GOAWAY after --max-requests, and graceful shutdown.

#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "config.h"
#include "cq/connection.h"
#include "cq/h3/connection.h"
#include "cq/tls/server.h"
#include "dispatch.h"
#include "exchange.h"
#include "log.h"
#include "net.h"
#include "router.h"

namespace ca {

using Instant = cq::Instant;
using Clock = std::chrono::steady_clock;

// Where a worker's HTTP/3 datagrams come from and go to.
struct H3Ingress {
  unsigned worker = 0;
  unsigned workers = 1;
  // Sends always use it. It is read here unless a dispatcher thread reads
  // it (Windows with several workers), in which case it is shared.
  std::shared_ptr<net::Socket> socket;
  bool reads_socket = true;
  // Datagrams other threads route to this worker (null with one worker),
  // and every worker's inbox by index, for forwarding.
  Inbox* inbox = nullptr;
  std::vector<Inbox*> peers;
};

struct H3Stats {
  uint64_t accepted = 0;   // connections
  uint64_t forwarded = 0;  // datagrams sent on to their owner
};

class H3Listener {
 public:
  H3Listener(const Config& config, const cq::tls::ServerConfig& tls, AccessLog& access_log, Services& services,
             H3Ingress ingress);
  ~H3Listener();
  // The socket to poll for datagrams, or kInvalid when a dispatcher reads it.
  net::socket_t socket() const noexcept {
    return ingress_.reads_socket ? ingress_.socket->get() : net::kInvalid;
  }
  // The inbox to poll, or kInvalid with one worker.
  net::socket_t inbox_fd() const noexcept { return ingress_.inbox ? ingress_.inbox->fd() : net::kInvalid; }

  void on_readable(Instant now);
  // Datagrams routed here by other threads.
  void on_inbox(Instant now);
  // Timers, handler retries and draining; call at least every 100 ms.
  void on_tick(Instant now);
  // Resumes the handlers that called Exchange::wake().
  void run_woken(Instant now);
  std::optional<Instant> next_timeout() const;
  void begin_shutdown(Instant now);
  size_t connections() const;
  const H3Stats& stats() const noexcept { return stats_; }

 private:
  struct Session;
  struct Stream;
  class H3Exchange;

  // Routes one received datagram: here, or to its owner's inbox.
  void on_received(cq::MutBytes dgram, const sockaddr_storage& from, net::socklen_type from_len, Instant now);
  void notify_forwarded();
  void serve_dirty(Instant now);
  void on_datagram(cq::MutBytes dgram, const sockaddr_storage& from, net::socklen_type from_len, Instant now);
  std::shared_ptr<Session> accept(const cq::wire::Header& h, const sockaddr_storage& from,
                                  net::socklen_type from_len);
  void serve(Session& s, Instant now);
  void start_request(Session& s, cq::h3::Event& ev);
  void resume_all(Session& s);
  void flush(const std::shared_ptr<Session>& s, Instant now);
  // Sends the first `n` datagrams packed in tx_ (lengths in tx_len_).
  void send_datagrams(const Session& s, size_t n);
  void remove(const std::shared_ptr<Session>& s);
  void send_version_negotiation(cq::Bytes dgram, const sockaddr_storage& from, net::socklen_type from_len);
  std::vector<std::shared_ptr<Session>> unique_sessions() const;

  const Config& config_;
  const cq::tls::ServerConfig& tls_;
  AccessLog& access_log_;
  Services& services_;
  cq::wire::TransportParams params_;
  H3Ingress ingress_;
  std::unordered_map<std::string, std::shared_ptr<Session>> sessions_;
  std::vector<std::weak_ptr<Session>> woken_;
  std::vector<std::shared_ptr<Session>> dirty_;  // received datagrams in the current batch
  // Datagrams for other workers, by worker, until the end of the batch.
  std::vector<DatagramBatch> outgoing_;
  DatagramBatch inbound_;
  H3Stats stats_;
  // Datagram slots for batched receive and send.
  std::vector<uint8_t> rx_, tx_;
  std::vector<sockaddr_storage> rx_from_;
  std::vector<size_t> tx_len_;
  bool gso_ = true;  // Linux UDP GSO, until the kernel refuses it
  bool stopping_ = false;
};

}  // namespace ca
