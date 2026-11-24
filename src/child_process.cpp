#include "child_process.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <system_error>

#ifdef _WIN32
#include <windows.h>

#include <thread>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace ca {

namespace fs = std::filesystem;

#ifdef _WIN32

#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif

namespace {

std::wstring widen(std::string_view s) {
  if (s.empty()) return {};
  const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring out(static_cast<size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
  return out;
}

std::string narrow(std::wstring_view s) {
  if (s.empty()) return {};
  const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<size_t>(n), '\0');
  WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
  return out;
}

std::string last_error_text() {
  const DWORD err = GetLastError();
  char buf[256] = {};
  FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err, 0, buf, sizeof(buf),
                 nullptr);
  std::string s = buf;
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == '.')) s.pop_back();
  return s + " (" + std::to_string(err) + ")";
}

// One argument for CommandLineToArgvW / the MSVC runtime.
std::wstring quote_arg(const std::wstring& a) {
  if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
  std::wstring out = L"\"";
  for (size_t i = 0;; ++i) {
    size_t slashes = 0;
    while (i < a.size() && a[i] == L'\\') {
      ++i;
      ++slashes;
    }
    if (i == a.size()) {
      out.append(slashes * 2, L'\\');
      break;
    }
    if (a[i] == L'"') {
      out.append(slashes * 2 + 1, L'\\');
    } else {
      out.append(slashes, L'\\');
    }
    out.push_back(a[i]);
  }
  out.push_back(L'"');
  return out;
}

class Handle {
 public:
  Handle() = default;
  explicit Handle(HANDLE h) : h_(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
  Handle(Handle&& o) noexcept : h_(std::exchange(o.h_, nullptr)) {}
  Handle& operator=(Handle&& o) noexcept {
    if (this != &o) {
      reset();
      h_ = std::exchange(o.h_, nullptr);
    }
    return *this;
  }
  ~Handle() { reset(); }
  HANDLE get() const { return h_; }
  HANDLE release() { return std::exchange(h_, nullptr); }
  void reset() {
    if (h_) CloseHandle(h_);
    h_ = nullptr;
  }

 private:
  HANDLE h_ = nullptr;
};

// A connected loopback TCP pair: `loop_end` non-blocking for the event loop,
// `thread_end` blocking for a bridge thread. Neither is inheritable. The
// accepted peer must be our own connecting socket: another local process
// racing to connect to the short-lived listener is turned away.
bool socket_pair(net::Socket& loop_end, net::Socket& thread_end) {
  net::Socket listener(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
  if (!listener.valid()) return false;
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int len = sizeof(a);
  if (bind(listener.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(listener.get(), 4) != 0 ||
      getsockname(listener.get(), reinterpret_cast<sockaddr*>(&a), &len) != 0)
    return false;
  net::Socket client(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
  if (!client.valid() || connect(client.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return false;
  sockaddr_in mine{};
  len = sizeof(mine);
  if (getsockname(client.get(), reinterpret_cast<sockaddr*>(&mine), &len) != 0) return false;
  for (int i = 0; i < 8; ++i) {
    sockaddr_in peer{};
    len = sizeof(peer);
    net::Socket s(accept(listener.get(), reinterpret_cast<sockaddr*>(&peer), &len));
    if (!s.valid()) return false;
    if (peer.sin_port != mine.sin_port || peer.sin_addr.s_addr != mine.sin_addr.s_addr) continue;
    SetHandleInformation(reinterpret_cast<HANDLE>(s.get()), HANDLE_FLAG_INHERIT, 0);
    int on = 1;
    setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof(on));
    setsockopt(client.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof(on));
    if (!net::set_nonblocking(s.get())) return false;
    loop_end = std::move(s);
    thread_end = std::move(client);
    return true;
  }
  return false;
}

// Child stdout/stderr -> socket, until EOF or the loop closes its end.
void pump_out(HANDLE pipe, net::socket_t sock) {
  std::vector<char> buf(64 * 1024);
  for (;;) {
    DWORD n = 0;
    if (!ReadFile(pipe, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr)) break;  // EOF: broken pipe
    const char* p = buf.data();
    while (n > 0) {
      const int sent = send(sock, p, static_cast<int>(n), 0);
      if (sent <= 0) goto done;
      p += sent;
      n -= static_cast<DWORD>(sent);
    }
  }
done:
  shutdown(sock, SD_SEND);
  closesocket(sock);
  CloseHandle(pipe);
}

// Socket -> child stdin, until the loop closes stdin or the child stops
// reading.
void pump_in(net::socket_t sock, HANDLE pipe) {
  std::vector<char> buf(64 * 1024);
  for (;;) {
    const int n = recv(sock, buf.data(), static_cast<int>(buf.size()), 0);
    if (n <= 0) break;
    const char* p = buf.data();
    DWORD left = static_cast<DWORD>(n);
    while (left > 0) {
      DWORD written = 0;
      if (!WriteFile(pipe, p, left, &written, nullptr)) goto done;
      p += written;
      left -= written;
    }
  }
done:
  CloseHandle(pipe);
  closesocket(sock);
}

}  // namespace

struct ChildProcess::Impl {
  Handle process, job;
  net::Socket in, out, err;
  bool exited = false;
  int code = 0;
};

ChildProcess::ChildProcess(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

ChildProcess::~ChildProcess() {
  impl_->in.reset();
  impl_->out.reset();
  impl_->err.reset();
  // Also ends anything the child started.
  if (impl_->job.get()) TerminateJobObject(impl_->job.get(), 1);
}

std::expected<std::unique_ptr<ChildProcess>, std::string> ChildProcess::spawn(const ProcessSpec& spec) {
  auto impl = std::make_unique<Impl>();
  SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
  // Child ends are inheritable; ours are not.
  HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr, err_r = nullptr, err_w = nullptr;
  if (!CreatePipe(&in_r, &in_w, &sa, 0)) return std::unexpected("CreatePipe: " + last_error_text());
  Handle child_in(in_r), our_in(in_w);
  if (!CreatePipe(&out_r, &out_w, &sa, 0)) return std::unexpected("CreatePipe: " + last_error_text());
  Handle our_out(out_r), child_out(out_w);
  if (!CreatePipe(&err_r, &err_w, &sa, 0)) return std::unexpected("CreatePipe: " + last_error_text());
  Handle our_err(err_r), child_err(err_w);
  for (HANDLE h : {our_in.get(), our_out.get(), our_err.get()}) SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);

  net::Socket in_thread, out_thread, err_thread;
  if (!socket_pair(impl->in, in_thread) || !socket_pair(impl->out, out_thread) ||
      !socket_pair(impl->err, err_thread))
    return std::unexpected("socket pair: " + net::error_text(net::last_error()));

  // Only the three pipe ends are inherited.
  HANDLE inherit[3] = {child_in.get(), child_out.get(), child_err.get()};
  SIZE_T attr_size = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
  std::vector<char> attr_buf(attr_size);
  auto* attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
  if (!InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size) ||
      !UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, sizeof(inherit), nullptr,
                                 nullptr))
    return std::unexpected("process attributes: " + last_error_text());
  struct AttrGuard {
    LPPROC_THREAD_ATTRIBUTE_LIST a;
    ~AttrGuard() { DeleteProcThreadAttributeList(a); }
  } attr_guard{attrs};

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = child_in.get();
  si.StartupInfo.hStdOutput = child_out.get();
  si.StartupInfo.hStdError = child_err.get();
  si.lpAttributeList = attrs;

  const std::wstring program = spec.program.wstring();
  std::wstring cmdline = quote_arg(program);
  for (const auto& a : spec.args) cmdline += L" " + quote_arg(widen(a));
  // Environment block: NAME=value\0 ... \0, sorted by name ignoring case.
  auto env = spec.env;
  std::sort(env.begin(), env.end(), [](const auto& x, const auto& y) {
    return _stricmp(x.first.c_str(), y.first.c_str()) < 0;
  });
  std::wstring block;
  for (const auto& [k, v] : env) {
    if (k.empty() || k.find('=') != std::string::npos || k.find('\0') != std::string::npos ||
        v.find('\0') != std::string::npos)
      continue;
    block += widen(k) + L"=" + widen(v);
    block.push_back(L'\0');
  }
  block.push_back(L'\0');
  if (env.empty()) block.push_back(L'\0');

  impl->job = Handle(CreateJobObjectW(nullptr, nullptr));
  if (!impl->job.get()) return std::unexpected("CreateJobObject: " + last_error_text());
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  SetInformationJobObject(impl->job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits));

  PROCESS_INFORMATION pi{};
  const std::wstring cwd = spec.cwd.wstring();
  if (!CreateProcessW(program.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                      CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                      block.data(), cwd.empty() ? nullptr : cwd.c_str(), &si.StartupInfo, &pi))
    return std::unexpected("CreateProcess " + narrow(program) + ": " + last_error_text());
  impl->process = Handle(pi.hProcess);
  Handle thread(pi.hThread);
  if (!AssignProcessToJobObject(impl->job.get(), pi.hProcess)) {
    TerminateProcess(pi.hProcess, 1);
    return std::unexpected("AssignProcessToJobObject: " + last_error_text());
  }
  ResumeThread(thread.get());
  // The child has its ends now; ours are owned by the bridge threads.
  child_in.reset();
  child_out.reset();
  child_err.reset();
  std::thread(pump_in, in_thread.release(), our_in.release()).detach();
  std::thread(pump_out, our_out.release(), out_thread.release()).detach();
  std::thread(pump_out, our_err.release(), err_thread.release()).detach();
  return std::unique_ptr<ChildProcess>(new ChildProcess(std::move(impl)));
}

namespace {

long socket_io_result(int n) {
  if (n > 0) return n;
  if (n == 0) return ChildProcess::kEof;
  return net::would_block(net::last_error()) ? ChildProcess::kWouldBlock : ChildProcess::kError;
}

}  // namespace

net::socket_t ChildProcess::stdin_handle() const noexcept { return impl_->in.get(); }
net::socket_t ChildProcess::stdout_handle() const noexcept { return impl_->out.get(); }
net::socket_t ChildProcess::stderr_handle() const noexcept { return impl_->err.get(); }

long ChildProcess::write_stdin(const char* data, size_t len) {
  if (!impl_->in.valid()) return kError;
  const int n = send(impl_->in.get(), data, static_cast<int>(std::min<size_t>(len, 1 << 20)), 0);
  if (n >= 0) return n;
  return net::would_block(net::last_error()) ? kWouldBlock : kError;
}

void ChildProcess::close_stdin() {
  if (impl_->in.valid()) shutdown(impl_->in.get(), SD_SEND);
  impl_->in.reset();
}

long ChildProcess::read_stdout(char* buf, size_t len) {
  if (!impl_->out.valid()) return kEof;
  return socket_io_result(recv(impl_->out.get(), buf, static_cast<int>(len), 0));
}

long ChildProcess::read_stderr(char* buf, size_t len) {
  if (!impl_->err.valid()) return kEof;
  return socket_io_result(recv(impl_->err.get(), buf, static_cast<int>(len), 0));
}

void ChildProcess::kill() {
  if (impl_->job.get()) TerminateJobObject(impl_->job.get(), 1);
}

std::optional<int> ChildProcess::exit_code() {
  if (impl_->exited) return impl_->code;
  if (WaitForSingleObject(impl_->process.get(), 0) != WAIT_OBJECT_0) return std::nullopt;
  DWORD code = 0;
  GetExitCodeProcess(impl_->process.get(), &code);
  impl_->exited = true;
  impl_->code = static_cast<int>(code);
  return impl_->code;
}

std::optional<fs::path> find_program(const std::string& name) {
  std::error_code ec;
  const fs::path p = fs::path(widen(name));
  std::vector<std::wstring> exts = {L""};
  wchar_t pathext[1024] = {};
  const DWORD n = GetEnvironmentVariableW(L"PATHEXT", pathext, 1024);
  std::wstring list = n > 0 && n < 1024 ? std::wstring(pathext, n) : L".COM;.EXE;.BAT;.CMD";
  for (size_t start = 0; start <= list.size();) {
    const size_t end = std::min(list.find(L';', start), list.size());
    if (end > start) exts.push_back(list.substr(start, end - start));
    start = end + 1;
  }
  auto try_path = [&](const fs::path& base) -> std::optional<fs::path> {
    for (const auto& e : exts) {
      fs::path c = base;
      if (!e.empty()) c += e;
      if (fs::is_regular_file(c, ec)) return fs::absolute(c, ec);
    }
    return std::nullopt;
  };
  if (p.has_parent_path() || p.is_absolute()) return try_path(p);
  wchar_t path[32768] = {};
  const DWORD m = GetEnvironmentVariableW(L"PATH", path, 32768);
  const std::wstring dirs(path, m);
  for (size_t start = 0; start <= dirs.size();) {
    const size_t end = std::min(dirs.find(L';', start), dirs.size());
    if (end > start) {
      if (auto found = try_path(fs::path(dirs.substr(start, end - start)) / p)) return found;
    }
    start = end + 1;
  }
  return std::nullopt;
}

std::vector<std::pair<std::string, std::string>> system_environment() {
  std::vector<std::pair<std::string, std::string>> out;
  for (const wchar_t* name :
       {L"PATH", L"SystemRoot", L"SystemDrive", L"WINDIR", L"COMSPEC", L"PATHEXT", L"TEMP", L"TMP"}) {
    wchar_t buf[32768] = {};
    const DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    if (n > 0 && n < 32768) out.emplace_back(narrow(name), narrow(std::wstring_view(buf, n)));
  }
  return out;
}

#else  // POSIX

namespace {

void close_fd(int& fd) {
  if (fd >= 0) ::close(fd);
  fd = -1;
}

long fd_io_result(ssize_t n) {
  if (n > 0) return static_cast<long>(n);
  if (n == 0) return ChildProcess::kEof;
  return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? ChildProcess::kWouldBlock
                                                                     : ChildProcess::kError;
}

}  // namespace

struct ChildProcess::Impl {
  pid_t pid = -1;
  int in = -1, out = -1, err = -1;
  bool reaped = false;
  int code = 0;
};

ChildProcess::ChildProcess(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

ChildProcess::~ChildProcess() {
  close_fd(impl_->in);
  close_fd(impl_->out);
  close_fd(impl_->err);
  if (!impl_->reaped && impl_->pid > 0) {
    ::kill(-impl_->pid, SIGKILL);
    int st = 0;
    waitpid(impl_->pid, &st, 0);
  }
}

std::expected<std::unique_ptr<ChildProcess>, std::string> ChildProcess::spawn(const ProcessSpec& spec) {
  int in[2], out[2], err[2];
  if (pipe2(in, O_CLOEXEC) != 0) return std::unexpected(std::string("pipe: ") + std::strerror(errno));
  if (pipe2(out, O_CLOEXEC) != 0) {
    ::close(in[0]);
    ::close(in[1]);
    return std::unexpected(std::string("pipe: ") + std::strerror(errno));
  }
  if (pipe2(err, O_CLOEXEC) != 0) {
    for (int fd : {in[0], in[1], out[0], out[1]}) ::close(fd);
    return std::unexpected(std::string("pipe: ") + std::strerror(errno));
  }
  // Everything the child needs, prepared before fork (only async-signal-safe
  // calls are allowed after it).
  const std::string program = spec.program.string();
  const std::string cwd = spec.cwd.string();
  std::vector<std::string> argv_s = {program};
  argv_s.insert(argv_s.end(), spec.args.begin(), spec.args.end());
  std::vector<std::string> env_s;
  for (const auto& [k, v] : spec.env) env_s.push_back(k + "=" + v);
  std::vector<char*> argv, envp;
  for (auto& s : argv_s) argv.push_back(s.data());
  argv.push_back(nullptr);
  for (auto& s : env_s) envp.push_back(s.data());
  envp.push_back(nullptr);

  const pid_t pid = fork();
  if (pid < 0) {
    for (int fd : {in[0], in[1], out[0], out[1], err[0], err[1]}) ::close(fd);
    return std::unexpected(std::string("fork: ") + std::strerror(errno));
  }
  if (pid == 0) {
    setpgid(0, 0);
    dup2(in[0], 0);
    dup2(out[1], 1);
    dup2(err[1], 2);
    signal(SIGPIPE, SIG_DFL);  // the server ignores it; exec keeps ignored signals
    if (!cwd.empty() && chdir(cwd.c_str()) != 0) _exit(126);
    execve(program.c_str(), argv.data(), envp.data());
    _exit(127);
  }
  ::close(in[0]);
  ::close(out[1]);
  ::close(err[1]);
  for (int fd : {in[1], out[0], err[0]}) fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
  auto impl = std::make_unique<Impl>();
  impl->pid = pid;
  impl->in = in[1];
  impl->out = out[0];
  impl->err = err[0];
  return std::unique_ptr<ChildProcess>(new ChildProcess(std::move(impl)));
}

net::socket_t ChildProcess::stdin_handle() const noexcept { return impl_->in; }
net::socket_t ChildProcess::stdout_handle() const noexcept { return impl_->out; }
net::socket_t ChildProcess::stderr_handle() const noexcept { return impl_->err; }

long ChildProcess::write_stdin(const char* data, size_t len) {
  if (impl_->in < 0) return kError;
  const ssize_t n = ::write(impl_->in, data, len);
  if (n >= 0) return static_cast<long>(n);
  return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? kWouldBlock : kError;
}

void ChildProcess::close_stdin() { close_fd(impl_->in); }

long ChildProcess::read_stdout(char* buf, size_t len) {
  if (impl_->out < 0) return kEof;
  return fd_io_result(::read(impl_->out, buf, len));
}

long ChildProcess::read_stderr(char* buf, size_t len) {
  if (impl_->err < 0) return kEof;
  return fd_io_result(::read(impl_->err, buf, len));
}

void ChildProcess::kill() {
  if (!impl_->reaped && impl_->pid > 0) ::kill(-impl_->pid, SIGKILL);
}

std::optional<int> ChildProcess::exit_code() {
  if (impl_->reaped) return impl_->code;
  int st = 0;
  if (waitpid(impl_->pid, &st, WNOHANG) != impl_->pid) return std::nullopt;
  impl_->reaped = true;
  impl_->code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
  return impl_->code;
}

std::optional<fs::path> find_program(const std::string& name) {
  std::error_code ec;
  const fs::path p(name);
  auto ok = [&](const fs::path& c) { return fs::is_regular_file(c, ec) && access(c.c_str(), X_OK) == 0; };
  if (p.has_parent_path()) {
    if (ok(p)) return fs::absolute(p, ec);
    return std::nullopt;
  }
  const char* path = std::getenv("PATH");
  const std::string dirs = path ? path : "/usr/bin:/bin";
  for (size_t start = 0; start <= dirs.size();) {
    const size_t end = std::min(dirs.find(':', start), dirs.size());
    if (end > start) {
      const fs::path c = fs::path(dirs.substr(start, end - start)) / p;
      if (ok(c)) return c;
    }
    start = end + 1;
  }
  return std::nullopt;
}

std::vector<std::pair<std::string, std::string>> system_environment() {
  std::vector<std::pair<std::string, std::string>> out;
  for (const char* name : {"PATH", "LD_LIBRARY_PATH", "TZ", "LANG"}) {
    if (const char* v = std::getenv(name)) out.emplace_back(name, v);
  }
  return out;
}

#endif

}  // namespace ca
