#pragma once

// PEM files (RFC 7468): certificate chains and unencrypted private keys.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ca {

struct PemBlock {
  std::string label;  // e.g. "CERTIFICATE", "PRIVATE KEY"
  std::vector<uint8_t> der;
};

// Every BEGIN/END block in `text`, in order. Error text for a malformed block.
std::expected<std::vector<PemBlock>, std::string> parse_pem(std::string_view text);

// Leaf first, then intermediates, as in the file.
std::expected<std::vector<std::vector<uint8_t>>, std::string> load_certificate_chain(const std::filesystem::path& file);
// PKCS#8 ("PRIVATE KEY") or traditional "EC PRIVATE KEY" / "RSA PRIVATE KEY".
// Encrypted keys are rejected.
std::expected<std::vector<uint8_t>, std::string> load_private_key(const std::filesystem::path& file);

}  // namespace ca
