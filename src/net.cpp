#include "net.h"

#include <cstring>

#ifdef _WIN32
#include <mstcpip.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)  // missing from MinGW's headers
#endif
#ifndef IP_DONTFRAGMENT
#define IP_DONTFRAGMENT 14
#endif
#ifndef IPV6_DONTFRAG
#define IPV6_DONTFRAG 14
#endif
#else
#include <cerrno>
#endif

namespace ca::net {

Init::Init() {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
}

Init::~Init() {
#ifdef _WIN32
  WSACleanup();
#endif
}

Socket& Socket::operator=(Socket&& o) noexcept {
  if (this != &o) {
    reset();
    s_ = o.s_;
    o.s_ = kInvalid;
  }
  return *this;
}

void Socket::reset() noexcept {
  if (s_ == kInvalid) return;
#ifdef _WIN32
  closesocket(s_);
#else
  close(s_);
#endif
  s_ = kInvalid;
}

int last_error() noexcept {
#ifdef _WIN32
  return WSAGetLastError();
#else
  return errno;
#endif
}

bool would_block(int err) noexcept {
#ifdef _WIN32
  return err == WSAEWOULDBLOCK;
#else
  return err == EAGAIN || err == EWOULDBLOCK;
#endif
}

std::string error_text(int err) {
#ifdef _WIN32
  char buf[256] = {};
  FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, static_cast<DWORD>(err), 0, buf,
                 sizeof(buf), nullptr);
  std::string s = buf;
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == '.')) s.pop_back();
  return s + " (" + std::to_string(err) + ")";
#else
  return std::string(std::strerror(err)) + " (" + std::to_string(err) + ")";
#endif
}

bool set_nonblocking(socket_t s) noexcept {
#ifdef _WIN32
  u_long on = 1;
  return ioctlsocket(s, FIONBIO, &on) == 0;
#else
  const int flags = fcntl(s, F_GETFL, 0);
  return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

namespace {

std::expected<Socket, std::string> bound(const std::string& address, uint16_t port, int type, bool reuse_port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = type;
  hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV;
  addrinfo* res = nullptr;
  const std::string port_text = std::to_string(port);
  if (getaddrinfo(address.c_str(), port_text.c_str(), &hints, &res) != 0 || !res) {
    return std::unexpected("not a numeric address: " + address);
  }
  Socket s(socket(res->ai_family, res->ai_socktype, res->ai_protocol));
  if (!s.valid()) {
    freeaddrinfo(res);
    return std::unexpected("socket: " + error_text(last_error()));
  }
  if (res->ai_family == AF_INET6) {
    int off = 0;  // also accept IPv4 on "::"
    setsockopt(s.get(), IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&off), sizeof(off));
  }
#ifdef _WIN32
  // Exclusive ownership of the port (Windows SO_REUSEADDR would let another
  // process steal it).
  int on = 1;
  setsockopt(s.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&on), sizeof(on));
  (void)reuse_port;
#else
  if (type == SOCK_STREAM) {
    int on = 1;
    setsockopt(s.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  }
#ifdef SO_REUSEPORT
  // Only sockets of the same user may join the group (Linux).
  if (reuse_port) {
    int on = 1;
    if (setsockopt(s.get(), SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) != 0) {
      freeaddrinfo(res);
      return std::unexpected("SO_REUSEPORT: " + error_text(last_error()));
    }
  }
#else
  (void)reuse_port;
#endif
#endif
  const int rc = ::bind(s.get(), res->ai_addr, static_cast<socklen_type>(res->ai_addrlen));
  freeaddrinfo(res);
  if (rc != 0) return std::unexpected("bind " + address + ":" + port_text + ": " + error_text(last_error()));
  if (!set_nonblocking(s.get())) return std::unexpected("non-blocking: " + error_text(last_error()));
  return s;
}

}  // namespace

std::expected<Socket, std::string> bind_udp(const std::string& address, uint16_t port, bool reuse_port) {
  auto s = bound(address, port, SOCK_DGRAM, reuse_port);
  if (!s) return s;
#ifdef _WIN32
  // Otherwise an ICMP port-unreachable from one client fails the next
  // recvfrom with WSAECONNRESET.
  BOOL off = FALSE;
  DWORD bytes = 0;
  WSAIoctl(s->get(), SIO_UDP_CONNRESET, &off, sizeof(off), nullptr, 0, &bytes, nullptr, nullptr);
#endif
  int size = 4 << 20;
  setsockopt(s->get(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&size), sizeof(size));
  setsockopt(s->get(), SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&size), sizeof(size));
  // Never fragment: QUIC path MTU discovery relies on oversized probes being
  // dropped (RFC 9000 section 14), and fragments hurt everything else.
#ifdef _WIN32
  DWORD on = 1;
  setsockopt(s->get(), IPPROTO_IP, IP_DONTFRAGMENT, reinterpret_cast<const char*>(&on), sizeof(on));
  setsockopt(s->get(), IPPROTO_IPV6, IPV6_DONTFRAG, reinterpret_cast<const char*>(&on), sizeof(on));
#elif defined(__linux__)
  // PROBE: set DF but ignore the cached path MTU, so probes can test it.
  int probe = IP_PMTUDISC_PROBE;
  setsockopt(s->get(), IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof(probe));
  int probe6 = IPV6_PMTUDISC_PROBE;
  setsockopt(s->get(), IPPROTO_IPV6, IPV6_MTU_DISCOVER, &probe6, sizeof(probe6));
#endif
  return s;
}

std::expected<Socket, std::string> listen_tcp(const std::string& address, uint16_t port, int backlog,
                                              bool reuse_port) {
  auto s = bound(address, port, SOCK_STREAM, reuse_port);
  if (!s) return s;
  if (::listen(s->get(), backlog) != 0) return std::unexpected("listen: " + error_text(last_error()));
  return s;
}

std::string address_text(const sockaddr_storage& a) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (a.ss_family == AF_INET) {
    inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, buf, sizeof(buf));
  } else if (a.ss_family == AF_INET6) {
    const auto& a6 = reinterpret_cast<const sockaddr_in6&>(a);
    // IPv4-mapped addresses are logged as plain IPv4.
    if (IN6_IS_ADDR_V4MAPPED(&a6.sin6_addr)) {
      inet_ntop(AF_INET, reinterpret_cast<const uint8_t*>(&a6.sin6_addr) + 12, buf, sizeof(buf));
    } else {
      inet_ntop(AF_INET6, &a6.sin6_addr, buf, sizeof(buf));
    }
  }
  return buf;
}

uint16_t address_port(const sockaddr_storage& a) {
  if (a.ss_family == AF_INET) return ntohs(reinterpret_cast<const sockaddr_in&>(a).sin_port);
  if (a.ss_family == AF_INET6) return ntohs(reinterpret_cast<const sockaddr_in6&>(a).sin6_port);
  return 0;
}

std::expected<std::vector<Address>, std::string> resolve_tcp(const std::string& host, uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_NUMERICSERV;
  addrinfo* res = nullptr;
  const std::string port_text = std::to_string(port);
  if (const int rc = getaddrinfo(host.c_str(), port_text.c_str(), &hints, &res); rc != 0 || !res) {
#ifdef _WIN32
    return std::unexpected("cannot resolve " + host + ": " + error_text(rc));
#else
    return std::unexpected("cannot resolve " + host + ": " + gai_strerror(rc));
#endif
  }
  std::vector<Address> out;
  for (const addrinfo* ai = res; ai; ai = ai->ai_next) {
    if (ai->ai_addrlen > sizeof(sockaddr_storage)) continue;
    Address a;
    std::memcpy(&a.storage, ai->ai_addr, ai->ai_addrlen);
    a.len = static_cast<socklen_type>(ai->ai_addrlen);
    out.push_back(a);
  }
  freeaddrinfo(res);
  if (out.empty()) return std::unexpected("no address for " + host);
  return out;
}

std::expected<Socket, int> connect_tcp(const Address& to, bool& connected) {
  connected = false;
  Socket s(socket(to.storage.ss_family, SOCK_STREAM, IPPROTO_TCP));
  if (!s.valid() || !set_nonblocking(s.get())) return std::unexpected(last_error());
  int on = 1;
  setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof(on));
  if (::connect(s.get(), reinterpret_cast<const sockaddr*>(&to.storage), to.len) == 0) {
    connected = true;
    return s;
  }
  const int err = last_error();
#ifdef _WIN32
  if (err == WSAEWOULDBLOCK) return s;
#else
  if (err == EINPROGRESS) return s;
#endif
  return std::unexpected(err);
}

int socket_error(socket_t s) noexcept {
  int err = 0;
  socklen_type len = sizeof(err);
  if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) != 0) return last_error();
  return err;
}

int poll(pollfd_t* fds, size_t n, int timeout_ms) noexcept {
#ifdef _WIN32
  return WSAPoll(fds, static_cast<ULONG>(n), timeout_ms);
#else
  return ::poll(fds, static_cast<nfds_t>(n), timeout_ms);
#endif
}

}  // namespace ca::net
