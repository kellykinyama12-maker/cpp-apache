#pragma once

// Sockets and deadlines that handlers own (upstream connections), polled by
// the server loop next to the transports' sockets. A watch's callback runs
// from the loop, never from inside a handler; handlers use it to call
// Exchange::wake(), and do their (non-blocking) I/O when resumed.

#include <cstdint>
#include <functional>
#include <optional>
#include <unordered_map>
#include <vector>

#include "cq/time.h"
#include "net.h"

namespace ca {

class Reactor {
 public:
  using Id = uint64_t;
  using Callback = std::function<void()>;

  Id add(net::socket_t fd, short events, Callback on_ready);
  // POLLIN / POLLOUT; 0 leaves the socket out of poll().
  void set_events(Id id, short events);
  // The callback also runs once this passes; nullopt cancels it.
  void set_deadline(Id id, std::optional<cq::Instant> at);
  void remove(Id id);
  size_t size() const noexcept { return watches_.size(); }

  void add_pollfds(std::vector<net::pollfd_t>& fds);
  // Runs callbacks for the entries add_pollfds() added that have events.
  void on_poll(const std::vector<net::pollfd_t>& fds);
  // Runs callbacks whose deadline has passed.
  void on_tick(cq::Instant now);
  std::optional<cq::Instant> next_deadline() const;

 private:
  struct Watch {
    net::socket_t fd;
    short events;
    std::optional<cq::Instant> deadline;
    Callback on_ready;
  };
  void fire(Id id);

  std::unordered_map<Id, Watch> watches_;
  Id next_id_ = 1;
  size_t poll_base_ = 0;
  std::vector<Id> polled_;
};

}  // namespace ca
