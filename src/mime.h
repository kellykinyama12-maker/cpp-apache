#pragma once

#include <string_view>

namespace ca {

// Content type for a file name by extension (case-insensitive), defaulting to
// application/octet-stream. Same table as dart-apache `mime_types.dart`.
std::string_view mime_type_for(std::string_view file_name) noexcept;

}  // namespace ca
