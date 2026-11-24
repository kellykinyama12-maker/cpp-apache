#include "reactor.h"

namespace ca {

Reactor::Id Reactor::add(net::socket_t fd, short events, Callback on_ready) {
  const Id id = next_id_++;
  watches_.emplace(id, Watch{fd, events, std::nullopt, std::move(on_ready)});
  return id;
}

void Reactor::set_events(Id id, short events) {
  if (auto it = watches_.find(id); it != watches_.end()) it->second.events = events;
}

void Reactor::set_deadline(Id id, std::optional<cq::Instant> at) {
  if (auto it = watches_.find(id); it != watches_.end()) it->second.deadline = at;
}

void Reactor::remove(Id id) { watches_.erase(id); }

void Reactor::fire(Id id) {
  // Callbacks only schedule work, but copy in case one removes its watch.
  if (auto it = watches_.find(id); it != watches_.end()) {
    Callback cb = it->second.on_ready;
    cb();
  }
}

void Reactor::add_pollfds(std::vector<net::pollfd_t>& fds) {
  poll_base_ = fds.size();
  polled_.clear();
  for (const auto& [id, w] : watches_) {
    if (w.events == 0) continue;
    net::pollfd_t p{};
    p.fd = w.fd;
    p.events = w.events;
    fds.push_back(p);
    polled_.push_back(id);
  }
}

void Reactor::on_poll(const std::vector<net::pollfd_t>& fds) {
  for (size_t i = 0; i < polled_.size(); ++i) {
    if (fds[poll_base_ + i].revents) fire(polled_[i]);
  }
}

void Reactor::on_tick(cq::Instant now) {
  std::vector<Id> due;
  for (auto& [id, w] : watches_) {
    if (w.deadline && *w.deadline <= now) {
      w.deadline.reset();
      due.push_back(id);
    }
  }
  for (Id id : due) fire(id);
}

std::optional<cq::Instant> Reactor::next_deadline() const {
  std::optional<cq::Instant> next;
  for (const auto& [id, w] : watches_) {
    if (w.deadline && (!next || *w.deadline < *next)) next = w.deadline;
  }
  return next;
}

}  // namespace ca
