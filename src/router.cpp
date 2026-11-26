#include "router.h"

#include <chrono>
#include <format>

#include "proxy_handler.h"
#include "resolver.h"
#include "script_handler.h"
#include "static_cache.h"
#include "static_handler.h"

namespace ca {

namespace {

class FixedHandler : public Handler {
 public:
  FixedHandler(Exchange& ex, int status) : ex_(ex), status_(status) {}
  bool resume() override {
    if (done_ || ex_.cancelled()) return true;
    if (!started_) {
      started_ = true;
      const std::string title = std::format("{} {}", status_, reason_phrase(status_));
      body_ = std::format("<!doctype html>\n<title>{0}</title>\n<h1>{0}</h1>\n", title);
      Headers h;
      h.add("content-type", "text/html; charset=UTF-8");
      h.add("content-length", std::to_string(body_.size()));
      const bool head = ex_.request().method == "HEAD";
      if (!ex_.send_head(status_, h, head)) {
        ex_.abort();
        return done_ = true;
      }
      if (head) return done_ = true;
    }
    auto n = ex_.send_body(Bytes(reinterpret_cast<const uint8_t*>(body_.data()) + off_, body_.size() - off_), true);
    if (!n) {
      ex_.abort();
      return done_ = true;
    }
    off_ += *n;
    return done_ = off_ == body_.size();
  }

 private:
  Exchange& ex_;
  int status_;
  bool started_ = false;
  bool done_ = false;
  std::string body_;
  size_t off_ = 0;
};

}  // namespace

std::unique_ptr<Handler> error_handler(Exchange& ex, int status) { return std::make_unique<FixedHandler>(ex, status); }

std::unique_ptr<Handler> route(const Config& config, Services& services, Exchange& ex) {
  const Request& r = ex.request();
  // Transports leave `path` empty for a target they could not parse.
  if (r.path.empty()) return error_handler(ex, 400);
  if (services.reactor && services.upstreams) {
    if (const ProxyRoute* p = match_proxy_route(config, r.path)) return make_proxy_handler(config, services, ex, *p);
  }
  StaticCache* cache = (r.method == "GET" || r.method == "HEAD") ? services.static_cache : nullptr;
  const cq::Instant now = std::chrono::steady_clock::now();
  if (cache) {
    if (auto hit = cache->lookup(r.path, now)) return std::make_unique<StaticHandler>(config, ex, std::move(*hit));
  }
  Resolution res = resolve(config, r.path, r.raw_path, r.query);
  if (res.kind == Resolution::Kind::NotFound && config.front_controller) {
    // Requests for missing files run the front controller with the
    // original REQUEST_URI (Laravel, Symfony, WordPress permalinks).
    Resolution fc = resolve(config, *config.front_controller, *config.front_controller, "");
    if (fc.kind == Resolution::Kind::Script) {
      fc.path_info.clear();
      res = std::move(fc);
    }
  }
  if (res.kind == Resolution::Kind::Script && services.reactor && services.upstreams) {
    if (res.script && res.script->kind == ScriptMapping::Kind::FastCgi)
      return make_fastcgi_handler(config, services, ex, std::move(res));
    return make_cgi_handler(config, services, ex, std::move(res));
  }
  if (cache) cache->store(r.path, res, now);
  return std::make_unique<StaticHandler>(config, ex, std::move(res));
}

}  // namespace ca
