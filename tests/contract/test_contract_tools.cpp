// Contract cases of nrp-cli and nrp-server, run as real processes.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <string>
#include <vector>

#include "contract/contract_support.hpp"
#include "support/process_helper.hpp"

using namespace nrp;
using namespace nrp::test;

namespace {

/// Exit code of a program whose input ends at once.
int run(const std::string& program, const std::vector<std::string>& arguments) {
  ChildProcess process;
  NRP_CHECK(process.start(program, arguments, true));
  process.close_stdin();
  return process.wait();
}

}  // namespace

NRP_TEST(contract, the_server_takes_no_number_it_cannot_hold) {
  // 65537 would be port 1.
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "65537"}), 1);
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0", "--workers", "two"}), 1);
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0", "--max-sessions", "-1"}), 1);
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0"}), 0);
}

NRP_TEST(contract, the_server_takes_no_option_it_does_not_know) {
  // The store would silently not be used.
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0", "--stroe", "x"}), 1);
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0", "--store"}), 1);
}

NRP_TEST(contract, the_server_does_not_run_without_its_port_file) {
  const ScratchDirectory scratch;
  NRP_CHECK_EQ(run(NRP_SERVER_EXE, {"--port", "0", "--port-file", scratch.file("missing/port.txt")}), 1);
}

NRP_TEST(contract, the_cli_takes_no_number_it_cannot_read) {
  NRP_CHECK_EQ(run(NRP_CLI_EXE, {"plan", "--steps", "six"}), 1);
  NRP_CHECK_EQ(run(NRP_CLI_EXE, {"plan", "--scenario", "random:one:2"}), 1);
  NRP_CHECK_EQ(run(NRP_CLI_EXE, {"plan", "--scenario", "random:1:4294967297"}), 1);
  NRP_CHECK_EQ(run(NRP_CLI_EXE, {"plan", "--scenario", "random:1:2"}), 0);
}
