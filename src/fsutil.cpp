#include "fsutil.h"

#include <string>
#include <system_error>

#ifdef _WIN32
#include <windows.h>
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
  std::error_code ec;
  auto c = std::filesystem::canonical(p, ec);
  if (ec) return std::nullopt;
  return c;
#endif
}

}  // namespace ca
