// Network Recovery Planner - framed protocol server executable.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>

#include "nrp/runtime.hpp"
#include "nrp/version.hpp"

namespace {

const char* kUsage =
    "nrp-server [options]\n"
    "  --port N            listen port (0 selects an ephemeral port)\n"
    "  --bind ADDRESS      bind address (default 127.0.0.1)\n"
    "  --store PATH        durable store path (persistence is disabled without it)\n"
    "  --workers N         worker threads (default 4)\n"
    "  --port-file PATH    write the bound port, epoch and boot identity to PATH\n"
    "  --crash-point NAME  fault injection boundary (documented in the README)\n"
    "  --run-forever       do not exit when stdin closes\n"
    "  --max-sessions N    session table bound\n";

std::string argument(int argc, char** argv, const char* flag, const char* fallback) {
  for (int index = 1; index + 1 < argc; ++index) {
    if (std::strcmp(argv[index], flag) == 0) return argv[index + 1];
  }
  return fallback;
}

/// Reads a decimal number no larger than the limit: digits only, nothing before or behind.
bool parse_number(const std::string& text, std::uint64_t limit, std::uint64_t* out) {
  if (text.empty()) return false;
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    const auto digit = static_cast<std::uint64_t>(c - '0');
    if (value > (UINT64_MAX - digit) / 10) return false;
    value = value * 10 + digit;
  }
  if (value > limit) return false;
  *out = value;
  return true;
}

/// The first word that is no option, or an option without its value. Empty when all are known.
std::string unknown_option(int argc, char** argv) {
  static const char* const with_value[] = {"--port",      "--bind",        "--store",       "--workers",
                                           "--port-file", "--crash-point", "--max-sessions"};
  for (int index = 1; index < argc; ++index) {
    const std::string word = argv[index];
    if (word == "--run-forever" || word == "--help") continue;
    if (std::find(std::begin(with_value), std::end(with_value), word) == std::end(with_value) ||
        ++index >= argc) {
      return word;
    }
  }
  return {};
}

bool has_flag(int argc, char** argv, const char* flag) {
  for (int index = 1; index < argc; ++index) {
    if (std::strcmp(argv[index], flag) == 0) return true;
  }
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  using namespace nrp;
  if (has_flag(argc, argv, "--help")) {
    std::fputs(kUsage, stdout);
    return 0;
  }
  if (const std::string unknown = unknown_option(argc, argv); !unknown.empty()) {
    std::fprintf(stderr, "option is unknown or lacks its value: %s\n%s", unknown.c_str(), kUsage);
    return 1;
  }
  std::uint64_t port_number = 0;
  std::uint64_t worker_count = 0;
  std::uint64_t session_bound = 0;
  if (!parse_number(argument(argc, argv, "--port", "0"), 65535, &port_number) ||
      !parse_number(argument(argc, argv, "--workers", "4"), 1024, &worker_count) ||
      !parse_number(argument(argc, argv, "--max-sessions", "64"), 65536, &session_bound)) {
    std::fprintf(stderr, "a number is malformed or out of range\n%s", kUsage);
    return 1;
  }
  const auto port = static_cast<std::uint16_t>(port_number);
  const std::string bind_address = argument(argc, argv, "--bind", "127.0.0.1");
  const std::string store_path = argument(argc, argv, "--store", "");
  const auto workers = static_cast<std::uint32_t>(worker_count);
  const auto max_sessions = static_cast<std::uint32_t>(session_bound);
  const std::string port_file = argument(argc, argv, "--port-file", "");
  const std::string crash_name = argument(argc, argv, "--crash-point", "");
  const bool run_forever = has_flag(argc, argv, "--run-forever");

  ServiceConfig config;
  config.worker_threads = workers;
  config.max_sessions = max_sessions;
  config.persist = !store_path.empty();
  const Result<CrashPoint> crash = parse_crash_point(crash_name);
  if (!crash.ok()) {
    std::fprintf(stderr, "%s\n", crash.status().to_string().c_str());
    return 1;
  }
  config.crash_point = crash.value();

  const Result<std::shared_ptr<PlannerService>> service = PlannerService::start(config, store_path);
  if (!service.ok()) {
    std::fprintf(stderr, "service start failed: %s\n", service.status().to_string().c_str());
    return 1;
  }
  ServerConfig server_config;
  server_config.port = port;
  server_config.bind_address = bind_address;
  server_config.max_sessions = max_sessions;
  const Result<std::unique_ptr<PlanningServer>> server =
      PlanningServer::start(service.value(), server_config);
  if (!server.ok()) {
    std::fprintf(stderr, "server start failed: %s\n", server.status().to_string().c_str());
    return 1;
  }
  std::printf("NRP_SERVER_READY port=%u epoch=%llu boot=%llu\n", server.value()->port(),
              static_cast<unsigned long long>(service.value()->epoch().value()),
              static_cast<unsigned long long>(service.value()->boot().value()));
  std::fflush(stdout);
  if (!port_file.empty()) {
    std::ofstream out(port_file, std::ios::trunc);
    out << server.value()->port() << ' ' << service.value()->epoch().value() << ' '
        << service.value()->boot().value() << '\n';
    out.flush();
    if (!out) {
      std::fprintf(stderr, "cannot write the port file %s\n", port_file.c_str());
      return 1;
    }
  }

  if (run_forever) {
    while (true) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  }
  int character = 0;
  while ((character = std::getchar()) != EOF) {
    (void)character;
  }
  (void)server.value()->shutdown();
  (void)service.value()->shutdown();
  std::printf("NRP_SERVER_STOPPED\n");
  return 0;
}
