#pragma once

// Hot static files in memory (`--static-cache`, as in dart-apache): a
// worker's cache of File resolutions with the file's bytes, keyed by the
// decoded URL path. A hit is served with no file-system access at all.
// Within `ttl` of being loaded or checked an entry is used as is (like
// dart-apache's one second, or nginx's open_file_cache_valid); after that the
// next request for it resolves the path again with every resolver check, and
// reuses the bytes only if the same file has the same size and mtime. Files
// larger than `--static-cache-max-bytes` are not held, and a byte budget
// evicts the least recently used entries. Not thread-safe: one per worker.

#include <chrono>
#include <cstdint>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "cq/time.h"
#include "resolver.h"

namespace ca {

class StaticCache {
 public:
  static constexpr uint64_t kDefaultBudget = 64 * 1024 * 1024;  // dart-apache's, per worker
  static constexpr cq::Duration kDefaultTtl = std::chrono::seconds(1);

  StaticCache(uint64_t max_file_bytes, uint64_t budget = kDefaultBudget, cq::Duration ttl = kDefaultTtl)
      : max_file_(max_file_bytes), budget_(budget), ttl_(ttl) {}

  // A fresh File resolution for `url_path`, with its contents, or nullopt.
  std::optional<Resolution> lookup(std::string_view url_path, cq::Instant now);
  // After a miss: `res` is how `url_path` resolved. If it is a File that
  // fits, its contents are kept (read now, or reused when unchanged) and
  // `res` gets them too.
  void store(std::string_view url_path, Resolution& res, cq::Instant now);

  uint64_t hits() const noexcept { return hits_; }
  uint64_t misses() const noexcept { return misses_; }
  uint64_t bytes() const noexcept { return bytes_; }
  size_t entries() const noexcept { return index_.size(); }

 private:
  struct Entry {
    std::string key;
    Resolution res;  // File, with `content`
    cq::Instant valid_until;
  };
  struct Hash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
  };
  using List = std::list<Entry>;

  void evict(List::iterator it);

  uint64_t max_file_, budget_;
  cq::Duration ttl_;
  List lru_;  // most recently used first
  std::unordered_map<std::string, List::iterator, Hash, std::equal_to<>> index_;
  uint64_t bytes_ = 0, hits_ = 0, misses_ = 0;
};

}  // namespace ca
