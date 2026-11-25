#include "fsutil.h"

#include <algorithm>
#include <cstdlib>
#include <string>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <climits>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif

namespace ca {

std::optional<std::filesystem::path> real_path(const std::filesystem::path& p) {
#ifdef _WIN32
  // FILE_FLAG_BACKUP_SEMANTICS opens directories too; sharing everything so
  // the probe never blocks writers.
  HANDLE h = CreateFileW(p.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (h == INVALID_HANDLE_VALUE) return std::nullopt;
  std::wstring buf(512, L'\0');
  DWORD n = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED);
  if (n >= buf.size()) {
    buf.resize(n + 1);
    n = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED);
  }
  CloseHandle(h);
  if (n == 0 || n >= buf.size()) return std::nullopt;
  buf.resize(n);
  // "\\?\C:\x" -> "C:\x"; "\\?\UNC\server\share" -> "\\server\share".
  if (buf.starts_with(L"\\\\?\\UNC\\")) {
    buf = L"\\\\" + buf.substr(8);
  } else if (buf.starts_with(L"\\\\?\\")) {
    buf = buf.substr(4);
  }
  return std::filesystem::path(buf);
#else
  char* r = ::realpath(p.c_str(), nullptr);
  if (!r) return std::nullopt;
  std::filesystem::path out(r);
  std::free(r);
  return out;
#endif
}

std::optional<FileInfo> file_info(const std::filesystem::path& p) {
  FileInfo info;
#ifdef _WIN32
  WIN32_FILE_ATTRIBUTE_DATA a{};
  if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &a)) return std::nullopt;
  if (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
    info.type = FileInfo::Type::Directory;
  } else if (a.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) {
    info.type = FileInfo::Type::Other;
  } else {
    info.type = FileInfo::Type::Regular;
  }
  info.size = (static_cast<uint64_t>(a.nFileSizeHigh) << 32) | a.nFileSizeLow;
  const uint64_t ft = (static_cast<uint64_t>(a.ftLastWriteTime.dwHighDateTime) << 32) | a.ftLastWriteTime.dwLowDateTime;
  // FILETIME counts 100 ns intervals since 1601-01-01.
  info.mtime_ns = (static_cast<int64_t>(ft) - 116444736000000000LL) * 100;
#else
  struct stat st{};
  if (::stat(p.c_str(), &st) != 0) return std::nullopt;
  info.type = S_ISREG(st.st_mode) ? FileInfo::Type::Regular
              : S_ISDIR(st.st_mode) ? FileInfo::Type::Directory
                                    : FileInfo::Type::Other;
  info.size = static_cast<uint64_t>(st.st_size);
  info.mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
#endif
  return info;
}

File::File(File&& o) noexcept {
#ifdef _WIN32
  h_ = std::exchange(o.h_, nullptr);
#else
  fd_ = std::exchange(o.fd_, -1);
#endif
}

File& File::operator=(File&& o) noexcept {
  if (this != &o) {
    close();
#ifdef _WIN32
    h_ = std::exchange(o.h_, nullptr);
#else
    fd_ = std::exchange(o.fd_, -1);
#endif
  }
  return *this;
}

File::~File() { close(); }

bool File::open(const std::filesystem::path& p) {
  close();
#ifdef _WIN32
  HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  h_ = h;
#else
  fd_ = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd_ < 0) return false;
#endif
  return true;
}

bool File::is_open() const noexcept {
#ifdef _WIN32
  return h_ != nullptr;
#else
  return fd_ >= 0;
#endif
}

long long File::read_at(uint64_t offset, void* buf, size_t len) {
#ifdef _WIN32
  OVERLAPPED ov{};
  ov.Offset = static_cast<DWORD>(offset);
  ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
  DWORD n = 0;
  if (!ReadFile(static_cast<HANDLE>(h_), buf, static_cast<DWORD>(std::min<size_t>(len, 1u << 30)), &n, &ov)) {
    return GetLastError() == ERROR_HANDLE_EOF ? 0 : -1;
  }
  return n;
#else
  for (;;) {
    const ssize_t n = ::pread(fd_, buf, len, static_cast<off_t>(offset));
    if (n >= 0 || errno != EINTR) return n;
  }
#endif
}

void File::close() noexcept {
#ifdef _WIN32
  if (h_) CloseHandle(static_cast<HANDLE>(h_));
  h_ = nullptr;
#else
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
#endif
}

#ifdef __linux__
File::Beneath File::open_beneath(int dir_fd, const char* rel, FileInfo& info) {
  close();
  open_how how{};
  // O_NONBLOCK: opening a FIFO must not wait for a writer.
  how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
  how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
  const long fd = ::syscall(SYS_openat2, dir_fd, rel, &how, sizeof(how));
  if (fd < 0) {
    if (errno == ENOENT || errno == ENOTDIR) return Beneath::Missing;
    return Beneath::Fallback;  // ELOOP (a symlink), EXDEV, ENOSYS, EACCES, ...
  }
  fd_ = static_cast<int>(fd);
  struct stat st{};
  if (::fstat(fd_, &st) != 0) {
    close();
    return Beneath::Fallback;
  }
  info.type = S_ISREG(st.st_mode) ? FileInfo::Type::Regular
              : S_ISDIR(st.st_mode) ? FileInfo::Type::Directory
                                    : FileInfo::Type::Other;
  info.size = static_cast<uint64_t>(st.st_size);
  info.mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
  if (info.type != FileInfo::Type::Regular) close();  // only files are read
  return Beneath::Opened;
}
#endif

}  // namespace ca
