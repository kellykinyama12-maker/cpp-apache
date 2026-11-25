// cpp-apache: a pure C++ web server on cpp-quiche. See docs/PLAN.md.

#include <cstdio>
#include <filesystem>
#include <string_view>
#include <vector>

#include "config.h"
#include "net.h"
#include "server.h"

int main(int argc, char** argv) {
  std::vector<std::string_view> args(argv + 1, argv + argc);
  auto config = ca::parse_args(args, std::filesystem::current_path());
  if (!config) {
    std::fprintf(stderr, "%s\n", config.error().c_str());
    return 2;
  }
  ca::net::Init net;
  if (config->reload_pid) return ca::send_reload(*config->reload_pid);
  return ca::run_server(*config);
}
