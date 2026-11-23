#pragma once

#include <filesystem>
#include <optional>

namespace ca {

// The path the operating system actually opens, with every symlink and (on
// Windows) junction or mount point resolved; nullopt if it does not exist.
// MinGW's std::filesystem::canonical does not resolve junctions, so on
// Windows this asks the kernel (GetFinalPathNameByHandleW).
std::optional<std::filesystem::path> real_path(const std::filesystem::path& p);

}  // namespace ca
