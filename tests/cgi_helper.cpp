// A CGI program for the CGI handler tests. QUERY_STRING picks the behavior.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main() {
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  const char* q = std::getenv("QUERY_STRING");
  const std::string mode = q ? q : "";
  auto env = [](const char* name) {
    const char* v = std::getenv(name);
    return std::string(v ? v : "-");
  };
  if (mode == "echo") {
    std::string body;
    char buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), stdin)) > 0) body.append(buf, n);
    std::string out;
    for (const char* name : {"REQUEST_METHOD", "CONTENT_LENGTH", "CONTENT_TYPE", "SCRIPT_NAME", "PATH_INFO",
                             "QUERY_STRING", "HTTP_HOST", "HTTP_X_A", "HTTP_PROXY", "REDIRECT_STATUS"})
      out += std::string(name) + "=" + env(name) + "\n";
    out += "body=" + body + "\n";
    std::printf("Content-Type: text/plain\r\nX-Multi: 1\r\nX-Multi: 2\r\n\r\n%s", out.c_str());
  } else if (mode == "big") {
    std::printf("Status: 201 Made\nContent-Length: 1000000\n\n");
    std::string chunk(1000, 'x');
    for (int i = 0; i < 1000; ++i) {
      chunk[0] = static_cast<char>('a' + i % 26);
      std::fwrite(chunk.data(), 1, chunk.size(), stdout);
    }
  } else if (mode == "sleep") {
    std::this_thread::sleep_for(std::chrono::seconds(30));
  } else if (mode == "nohead") {
    std::printf("just text\n");
  } else if (mode == "short") {
    std::printf("Content-Length: 10\n\nabc");
  } else if (mode == "stderr") {
    std::fprintf(stderr, "something went wrong\n");
    std::printf("Status: 500\nContent-Type: text/plain\n\nfailed\n");
  } else if (mode == "redirect") {
    std::printf("Location: http://example.com/next\n\n");
  } else if (mode == "preamble") {
    std::printf("PHP Warning:  module loaded twice\nContent-Type: text/plain\n\nok");
  } else if (mode == "stream") {
    std::printf("Content-Type: text/plain\n\n");
    std::fflush(stdout);
    for (int i = 0; i < 300; ++i) {
      std::printf("tick %d\n", i);
      std::fflush(stdout);
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  } else {
    std::printf("Status: 400\n\nunknown mode\n");
  }
  return 0;
}
