#include "tls_context.h"

#include <openssl/bytestring.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <string_view>

#include "cq/crypto/signature.h"
#include "pem.h"

namespace ca {

namespace {

struct X509Deleter {
  void operator()(X509* x) const { X509_free(x); }
};
struct PKeyDeleter {
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using PKeyPtr = std::unique_ptr<EVP_PKEY, PKeyDeleter>;

X509Ptr parse_cert(const std::vector<uint8_t>& der) {
  const uint8_t* p = der.data();
  return X509Ptr(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
}

PKeyPtr parse_key(const std::vector<uint8_t>& der) {
  const uint8_t* p = der.data();
  return PKeyPtr(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size())));
}

std::expected<Identity, std::string> dev_identity(const std::string& name) {
  PKeyPtr key(EVP_PKEY_new());
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!key || !ec || !EC_KEY_generate_key(ec) || !EVP_PKEY_assign_EC_KEY(key.get(), ec)) {
    EC_KEY_free(ec);
    return std::unexpected("cannot generate a key: " + tls_error_text());
  }
  X509Ptr cert(X509_new());
  uint8_t serial[16];
  RAND_bytes(serial, sizeof(serial));
  serial[0] &= 0x7f;  // positive
  ASN1_INTEGER* sn = ASN1_INTEGER_new();
  BIGNUM* bn = BN_bin2bn(serial, sizeof(serial), nullptr);
  bool ok = cert && sn && bn && BN_to_ASN1_INTEGER(bn, sn) && X509_set_version(cert.get(), X509_VERSION_3) &&
            X509_set_serialNumber(cert.get(), sn) && X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) &&
            X509_gmtime_adj(X509_getm_notAfter(cert.get()), 30L * 24 * 3600) &&
            X509_set_pubkey(cert.get(), key.get());
  BN_free(bn);
  ASN1_INTEGER_free(sn);
  X509_NAME* subject = ok ? X509_get_subject_name(cert.get()) : nullptr;
  ok = ok && subject &&
       X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const uint8_t*>(name.c_str()), -1,
                                  -1, 0) &&
       X509_set_issuer_name(cert.get(), subject);
  if (ok) {
    const std::string san = "DNS:" + name;
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str());
    ok = ext && X509_add_ext(cert.get(), ext, -1);
    X509_EXTENSION_free(ext);
  }
  ok = ok && X509_sign(cert.get(), key.get(), EVP_sha256());
  if (!ok) return std::unexpected("cannot create a self-signed certificate: " + tls_error_text());
  Identity id;
  uint8_t* der = nullptr;
  int n = i2d_X509(cert.get(), &der);
  if (n <= 0) return std::unexpected("cannot encode the certificate");
  id.chain.emplace_back(der, der + n);
  OPENSSL_free(der);
  der = nullptr;
  n = i2d_PrivateKey(key.get(), &der);
  if (n <= 0) return std::unexpected("cannot encode the key");
  id.key.assign(der, der + n);
  OPENSSL_free(der);
  return id;
}

// The key must belong to the leaf certificate: sign and verify a probe.
bool key_matches(const cq::crypto::SigningKey& key, const std::vector<uint8_t>& leaf_der) {
  using cq::crypto::SignatureScheme;
  auto leaf = cq::crypto::VerifyKey::from_certificate(leaf_der);
  if (!leaf) return false;
  for (auto scheme : {SignatureScheme::EcdsaSecp256r1Sha256, SignatureScheme::EcdsaSecp384r1Sha384,
                      SignatureScheme::RsaPssRsaeSha256}) {
    if (!key.supports(scheme) || !leaf->supports(scheme)) continue;
    static constexpr std::string_view kProbe = "cpp-apache key check";
    const cq::Bytes msg(reinterpret_cast<const uint8_t*>(kProbe.data()), kProbe.size());
    std::vector<uint8_t> sig;
    return key.sign(scheme, msg, sig) && leaf->verify(scheme, msg, sig);
  }
  return false;
}

int select_alpn(SSL*, const uint8_t** out, uint8_t* out_len, const uint8_t* in, unsigned in_len, void*) {
  // Only HTTP/1.1 on TCP; HTTP/2 is not offered.
  CBS list;
  CBS_init(&list, in, in_len);
  while (CBS_len(&list) > 0) {
    CBS proto;
    if (!CBS_get_u8_length_prefixed(&list, &proto)) break;
    if (CBS_len(&proto) == 8 && std::memcmp(CBS_data(&proto), "http/1.1", 8) == 0) {
      *out = CBS_data(&proto);
      *out_len = 8;
      return SSL_TLSEXT_ERR_OK;
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

}  // namespace

std::string tls_error_text() {
  const uint32_t e = ERR_get_error();
  if (e == 0) return "unknown TLS error";
  char buf[256];
  ERR_error_string_n(e, buf, sizeof(buf));
  ERR_clear_error();
  return buf;
}

std::expected<Identity, std::string> load_identity(const Config& config) {
  if (config.dev && (!config.tls_cert || !config.tls_key)) return dev_identity(config.server_name);
  auto chain = load_certificate_chain(*config.tls_cert);
  if (!chain) return std::unexpected(chain.error());
  auto key = load_private_key(*config.tls_key);
  if (!key) return std::unexpected(key.error());
  return Identity{std::move(*chain), std::move(*key)};
}

std::expected<cq::tls::ServerConfig, std::string> quic_tls(const Identity& id) {
  auto key = cq::crypto::SigningKey::from_der(id.key);
  if (!key) return std::unexpected("unsupported or malformed private key");
  if (!key_matches(*key, id.chain.front())) return std::unexpected("the private key does not match the certificate");
  cq::tls::ServerConfig tls;
  tls.alpn = {"h3"};
  tls.key = std::make_shared<const cq::crypto::SigningKey>(std::move(*key));
  tls.certificate_chain = id.chain;
  return tls;
}

std::expected<TlsContext, std::string> TlsContext::create(const Identity& id) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx) return std::unexpected("SSL_CTX_new: " + tls_error_text());
  TlsContext out(ctx);
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  // Non-blocking writes: accept partial writes and a retried buffer that moved.
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  X509Ptr leaf = parse_cert(id.chain.front());
  if (!leaf || !SSL_CTX_use_certificate(ctx, leaf.get())) return std::unexpected("certificate: " + tls_error_text());
  for (size_t i = 1; i < id.chain.size(); ++i) {
    X509Ptr extra = parse_cert(id.chain[i]);
    if (!extra || !SSL_CTX_add1_chain_cert(ctx, extra.get())) {
      return std::unexpected("intermediate certificate: " + tls_error_text());
    }
  }
  PKeyPtr key = parse_key(id.key);
  if (!key || !SSL_CTX_use_PrivateKey(ctx, key.get())) return std::unexpected("private key: " + tls_error_text());
  if (!SSL_CTX_check_private_key(ctx)) return std::unexpected("the private key does not match the certificate");
  SSL_CTX_set_alpn_select_cb(ctx, select_alpn, nullptr);
  return out;
}

TlsContext::TlsContext(TlsContext&& o) noexcept : ctx_(o.ctx_) { o.ctx_ = nullptr; }
TlsContext& TlsContext::operator=(TlsContext&& o) noexcept {
  if (this != &o) {
    SSL_CTX_free(ctx_);
    ctx_ = o.ctx_;
    o.ctx_ = nullptr;
  }
  return *this;
}
TlsContext::~TlsContext() { SSL_CTX_free(ctx_); }

}  // namespace ca
