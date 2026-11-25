#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>

namespace ca {

// The path the operating system actually opens, with every symlink and (on
// Windows) junction or mount point resolved; nullopt if it does not exist.
// MinGW's std::filesystem::canonical does not resolve junctions, so on
// Windows this asks the kernel (GetFinalPathNameByHandleW).
std::optional<std::filesystem::path> real_path(const std::filesystem::path& p);

// One stat (GetFileAttributesExW on Windows): type, size and modification
// time; nullopt if it does not exist.
struct FileInfo {
  enum class Type : uint8_t { Regular, Directory, Other };
  Type type = Type::Other;
  uint64_t size = 0;
  int64_t mtime_ns = 0;  // since the Unix epoch
};
std::optional<FileInfo> file_info(const std::filesystem::path& p);

// A file open for reading at explicit offsets (pread / ReadFile with an
// offset): no stream buffer, no shared file position.
class File {
 public:
  File() = default;
  File(File&& o) noexcept;
  File& operator=(File&& o) noexcept;
  ~File();
  File(const File&) = delete;
  File& operator=(const File&) = delete;

  bool open(const std::filesystem::path& p);
  bool is_open() const noexcept;
  // Reads up to `len` bytes at `offset`; -1 on error, 0 at end of file.
  long long read_at(uint64_t offset, void* buf, size_t len);
  void close() noexcept;

#ifdef __linux__
  enum class Beneath : uint8_t { Opened, Missing, Fallback };
  // Opens `rel` (no leading '/') under the directory `dir_fd` with
  // openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS): one syscall that cannot
  // leave the directory. Fills `info` (fstat) when Opened. Fallback: the
  // path has a symlink, or the kernel lacks openat2; resolve it another way.
  Beneath open_beneath(int dir_fd, const char* rel, FileInfo& info);
#endif

 private:
#ifdef _WIN32
  void* h_ = nullptr;
#else
  int fd_ = -1;
#endif
};

}  // namespace ca
