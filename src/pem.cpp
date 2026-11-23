#include "pem.h"

#include <fstream>
#include <sstream>

namespace ca {

namespace {

int base64_value(char c) noexcept {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

std::expected<std::vector<uint8_t>, std::string> base64_decode(std::string_view s) {
  std::vector<uint8_t> out;
  uint32_t acc = 0;
  int bits = 0;
  size_t padding = 0;
  for (char c : s) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    if (c == '=') {
      ++padding;
      continue;
    }
    if (padding) return std::unexpected("data after base64 padding");
    const int v = base64_value(c);
    if (v < 0) return std::unexpected("invalid base64 character");
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>(acc >> bits));
    }
  }
  if (padding > 2 || bits >= 6) return std::unexpected("truncated base64");
  return out;
}

std::expected<std::string, std::string> read_file(const std::filesystem::path& file) {
  std::ifstream f(file, std::ios::binary);
  if (!f) return std::unexpected("cannot open " + file.string());
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

}  // namespace

std::expected<std::vector<PemBlock>, std::string> parse_pem(std::string_view text) {
  std::vector<PemBlock> blocks;
  constexpr std::string_view kBegin = "-----BEGIN ";
  constexpr std::string_view kDashes = "-----";
  size_t pos = 0;
  while ((pos = text.find(kBegin, pos)) != std::string_view::npos) {
    const size_t label_start = pos + kBegin.size();
    const size_t label_end = text.find(kDashes, label_start);
    if (label_end == std::string_view::npos) return std::unexpected("unterminated BEGIN line");
    PemBlock b;
    b.label = std::string(text.substr(label_start, label_end - label_start));
    const std::string end_line = "-----END " + b.label + "-----";
    const size_t body_start = label_end + kDashes.size();
    const size_t body_end = text.find(end_line, body_start);
    if (body_end == std::string_view::npos) return std::unexpected("missing " + end_line);
    std::string_view body = text.substr(body_start, body_end - body_start);
    // RFC 1421 headers ("Proc-Type: 4,ENCRYPTED") mean an encrypted block.
    if (body.find(':') != std::string_view::npos) return std::unexpected(b.label + " block has headers (encrypted?)");
    auto der = base64_decode(body);
    if (!der) return std::unexpected(b.label + ": " + der.error());
    b.der = std::move(*der);
    blocks.push_back(std::move(b));
    pos = body_end + end_line.size();
  }
  return blocks;
}

std::expected<std::vector<std::vector<uint8_t>>, std::string> load_certificate_chain(const std::filesystem::path& file) {
  auto text = read_file(file);
  if (!text) return std::unexpected(text.error());
  auto blocks = parse_pem(*text);
  if (!blocks) return std::unexpected(file.string() + ": " + blocks.error());
  std::vector<std::vector<uint8_t>> chain;
  for (auto& b : *blocks) {
    if (b.label == "CERTIFICATE") chain.push_back(std::move(b.der));
  }
  if (chain.empty()) return std::unexpected(file.string() + ": no CERTIFICATE block");
  return chain;
}

std::expected<std::vector<uint8_t>, std::string> load_private_key(const std::filesystem::path& file) {
  auto text = read_file(file);
  if (!text) return std::unexpected(text.error());
  auto blocks = parse_pem(*text);
  if (!blocks) return std::unexpected(file.string() + ": " + blocks.error());
  for (auto& b : *blocks) {
    if (b.label == "ENCRYPTED PRIVATE KEY") return std::unexpected(file.string() + ": encrypted keys are not supported");
    if (b.label == "PRIVATE KEY" || b.label == "EC PRIVATE KEY" || b.label == "RSA PRIVATE KEY") return std::move(b.der);
  }
  return std::unexpected(file.string() + ": no private key block");
}

}  // namespace ca
