#include "static_cache.h"

namespace ca {

std::optional<Resolution> StaticCache::lookup(std::string_view url_path, cq::Instant now) {
  auto it = index_.find(url_path);
  if (it == index_.end() || now >= it->second->valid_until) {
    ++misses_;
    return std::nullopt;
  }
  lru_.splice(lru_.begin(), lru_, it->second);
  ++hits_;
  return it->second->res;
}

void StaticCache::store(std::string_view url_path, Resolution& res, cq::Instant now) {
  auto it = index_.find(url_path);
  if (res.kind != Resolution::Kind::File || res.info.size > max_file_ || res.info.size > budget_) {
    if (it != index_.end()) evict(it->second);
    return;
  }
  if (it != index_.end()) {
    Entry& e = *it->second;
    const Resolution& old = e.res;
    if (old.file == res.file && old.info.size == res.info.size && old.info.mtime_ns == res.info.mtime_ns) {
      // Unchanged since it was read: keep the bytes, trust them for another ttl.
      e.valid_until = now + ttl_;
      lru_.splice(lru_.begin(), lru_, it->second);
      res.content = old.content;
      res.handle.reset();
      return;
    }
    evict(it->second);
  }
  // Read the whole file; one that changed size meanwhile is not cached.
  File f;
  if (res.handle && res.handle->is_open()) {
    f = std::move(*res.handle);
  } else if (!f.open(res.file)) {
    return;
  }
  auto content = std::make_shared<std::string>(static_cast<size_t>(res.info.size), '\0');
  size_t got = 0;
  while (got < content->size()) {
    const long long n = f.read_at(got, reinterpret_cast<uint8_t*>(content->data()) + got, content->size() - got);
    if (n <= 0) return;
    got += static_cast<size_t>(n);
  }
  uint8_t extra;
  if (f.read_at(got, &extra, 1) != 0) return;
  res.handle.reset();
  res.content = std::move(content);
  while (bytes_ + res.info.size > budget_ && !lru_.empty()) evict(std::prev(lru_.end()));
  lru_.push_front(Entry{std::string(url_path), res, now + ttl_});
  index_.emplace(lru_.front().key, lru_.begin());
  bytes_ += res.info.size;
}

void StaticCache::evict(List::iterator it) {
  bytes_ -= it->res.info.size;
  index_.erase(it->key);
  lru_.erase(it);
}

}  // namespace ca
