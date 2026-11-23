#include "server.h"

#include <array>
#include <chrono>

#include "cq/crypto/signature.h"
#include "h3_listener.h"
#include "log.h"
#include "net.h"
#include "pem.h"

namespace ca {

namespace {

volatile std::sig_atomic_t g_stop = 0;
extern "C" void on_stop_signal(int) { g_stop = 1; }

}  // namespace

void request_stop() noexcept { g_stop = 1; }

std::expected<cq::tls::ServerConfig, std::string> load_tls(const Config& config) {
  using cq::crypto::SignatureScheme;
  cq::tls::ServerConfig tls;
  tls.alpn = {"h3"};
  if (config.dev && (!config.tls_cert || !config.tls_key)) {
    auto key = cq::crypto::SigningKey::generate_ecdsa_p256();
    if (!key) return std::unexpected("cannot generate a key");
    auto cert = key->self_signed_certificate(config.server_name, 30);
    if (!cert) return std::unexpected("cannot create a self-signed certificate");
    tls.key = std::make_shared<const cq::crypto::SigningKey>(std::move(*key));
    tls.certificate_chain.push_back(std::move(*cert));
    return tls;
  }
  auto chain = load_certificate_chain(*config.tls_cert);
  if (!chain) return std::unexpected(chain.error());
  auto der = load_private_key(*config.tls_key);
  if (!der) return std::unexpected(der.error());
  auto key = cq::crypto::SigningKey::from_der(*der);
  if (!key) return std::unexpected(config.tls_key->string() + ": unsupported or malformed private key");
  // The key must belong to the leaf certificate: sign and verify a probe.
  auto leaf = cq::crypto::VerifyKey::from_certificate(chain->front());
  if (!leaf) return std::unexpected(config.tls_cert->string() + ": cannot read the certificate's public key");
  bool matched = false;
  for (auto scheme : {SignatureScheme::EcdsaSecp256r1Sha256, SignatureScheme::EcdsaSecp384r1Sha384,
                      SignatureScheme::RsaPssRsaeSha256}) {
    if (!key->supports(scheme) || !leaf->supports(scheme)) continue;
    static constexpr std::string_view kProbe = "cpp-apache key check";
    const cq::Bytes msg(reinterpret_cast<const uint8_t*>(kProbe.data()), kProbe.size());
    std::vector<uint8_t> sig;
    matched = key->sign(scheme, msg, sig) && leaf->verify(scheme, msg, sig);
    break;
  }
  if (!matched) return std::unexpected("the private key does not match the certificate in " + config.tls_cert->string());
  tls.key = std::make_shared<const cq::crypto::SigningKey>(std::move(*key));
  tls.certificate_chain = std::move(*chain);
  return tls;
}

int run_server(const Config& config) {
  if (config.h1) {
    log_error("HTTP/1.1 is not available yet (sprint B): start with --h3-only");
    return 2;
  }
  if (!config.proxy_routes.empty() || !config.scripts.empty() || !config.cgi_dirs.empty() ||
      config.front_controller) {
    log_error("--proxy, CGI and FastCGI are not available yet (sprints C and D)");
    return 2;
  }
  auto tls = load_tls(config);
  if (!tls) {
    log_error("{}", tls.error());
    return 2;
  }
  AccessLog access_log(config.access_log, config.access_log_file);
  H3Listener h3(config, *tls, access_log);
  if (auto r = h3.open(); !r) {
    log_error("{}", r.error());
    return 1;
  }
  std::signal(SIGINT, on_stop_signal);
  std::signal(SIGTERM, on_stop_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_stop_signal);  // Ctrl+Break / CTRL_BREAK_EVENT on Windows
#endif
  log_info("cpp-apache serving {} on {}:{} (HTTP/3){}", config.root.string(), config.address, config.port,
           config.dev ? ", self-signed certificate" : "");

  bool stopping = false;
  Instant deadline{};
  for (;;) {
    const Instant now = Clock::now();
    if (g_stop && !stopping) {
      stopping = true;
      deadline = now + std::chrono::seconds(config.grace_seconds);
      log_info("shutting down ({} connections)", h3.connections());
      h3.begin_shutdown(now);
    }
    if (stopping && (h3.connections() == 0 || now >= deadline)) {
      log_info("stopped ({} connections still open)", h3.connections());
      return 0;
    }
    h3.on_tick(now);
    auto wait = std::chrono::milliseconds(100);
    if (auto t = h3.next_timeout()) {
      const auto until = std::chrono::ceil<std::chrono::milliseconds>(*t - Clock::now());
      wait = std::clamp(until, std::chrono::milliseconds(0), wait);
    }
    std::array<net::pollfd_t, 1> fds{};
    fds[0].fd = h3.socket();
    fds[0].events = POLLIN;
    const int ready = net::poll(fds.data(), fds.size(), static_cast<int>(wait.count()));
    if (ready > 0 && (fds[0].revents & (POLLIN | POLLERR))) h3.on_readable(Clock::now());
  }
}

}  // namespace ca
