#pragma once

// Minimal portable socket layer: Winsock on Windows, BSD sockets elsewhere.

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace ca::net {

#ifdef _WIN32
using socket_t = SOCKET;
using socklen_type = int;
inline constexpr socket_t kInvalid = INVALID_SOCKET;
using pollfd_t = WSAPOLLFD;
#else
using socket_t = int;
using socklen_type = socklen_t;
inline constexpr socket_t kInvalid = -1;
using pollfd_t = pollfd;
#endif

// Winsock startup/cleanup for the process lifetime.
class Init {
 public:
  Init();
  ~Init();
  Init(const Init&) = delete;
  Init& operator=(const Init&) = delete;
};

// Owns a socket.
class Socket {
 public:
  Socket() = default;
  explicit Socket(socket_t s) noexcept : s_(s) {}
  Socket(Socket&& o) noexcept : s_(o.s_) { o.s_ = kInvalid; }
  Socket& operator=(Socket&& o) noexcept;
  ~Socket() { reset(); }
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  socket_t get() const noexcept { return s_; }
  bool valid() const noexcept { return s_ != kInvalid; }
  void reset() noexcept;
  // Gives up ownership.
  socket_t release() noexcept {
    const socket_t s = s_;
    s_ = kInvalid;
    return s;
  }

 private:
  socket_t s_ = kInvalid;
};

int last_error() noexcept;
bool would_block(int err) noexcept;
std::string error_text(int err);
bool set_nonblocking(socket_t s) noexcept;
// A bound UDP or TCP (listening) socket for `address`:`port`. "::" listens on
// IPv6 and IPv4. `reuse_port` (Linux) lets each worker bind its own socket
// on the port, with the kernel spreading flows across them by 4-tuple; it
// is ignored elsewhere, where the port stays exclusively owned.
std::expected<Socket, std::string> bind_udp(const std::string& address, uint16_t port, bool reuse_port = false);
std::expected<Socket, std::string> listen_tcp(const std::string& address, uint16_t port, int backlog = 512,
                                              bool reuse_port = false);
// "1.2.3.4" / "::1" without the port.
std::string address_text(const sockaddr_storage& a);
uint16_t address_port(const sockaddr_storage& a);

struct Address {
  sockaddr_storage storage{};
  socklen_type len = 0;
};
// Every address of `host` (blocking; used at startup).
std::expected<std::vector<Address>, std::string> resolve_tcp(const std::string& host, uint16_t port);
// A non-blocking TCP connect (TCP_NODELAY). `connected` is set when it
// completed at once; otherwise the socket becomes writable (or reports an
// error) when it does. The error is a socket error code.
std::expected<Socket, int> connect_tcp(const Address& to, bool& connected);
// SO_ERROR.
int socket_error(socket_t s) noexcept;
int poll(pollfd_t* fds, size_t n, int timeout_ms) noexcept;

}  // namespace ca::net
