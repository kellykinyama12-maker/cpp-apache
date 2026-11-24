#pragma once

// The server's TLS identity, shared by HTTP/3 (cpp-quiche's TLS 1.3) and
// HTTPS/1.1 (AWS-LC libssl over TCP).

#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <vector>

#include "config.h"
#include "cq/tls/server.h"

struct ssl_ctx_st;
struct ssl_st;

namespace ca {

struct Identity {
  std::vector<std::vector<uint8_t>> chain;  // DER, leaf first
  std::vector<uint8_t> key;                 // DER private key
};

// --tls-cert/--tls-key (PEM), or with --dev a fresh ECDSA P-256
// self-signed certificate for --server-name. The key must match the leaf.
std::expected<Identity, std::string> load_identity(const Config& config);

// TLS 1.3 for QUIC (ALPN h3).
std::expected<cq::tls::ServerConfig, std::string> quic_tls(const Identity& id);

// TLS 1.2+ over TCP, ALPN http/1.1.
class TlsContext {
 public:
  static std::expected<TlsContext, std::string> create(const Identity& id);
  TlsContext(TlsContext&&) noexcept;
  TlsContext& operator=(TlsContext&&) noexcept;
  ~TlsContext();
  ssl_ctx_st* get() const noexcept { return ctx_; }

 private:
  explicit TlsContext(ssl_ctx_st* ctx) noexcept : ctx_(ctx) {}
  ssl_ctx_st* ctx_ = nullptr;
};

// The first queued AWS-LC error, for logs.
std::string tls_error_text();

}  // namespace ca
