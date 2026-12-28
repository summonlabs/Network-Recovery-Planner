// Contract cases of the planning service, its server and its client.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "contract/contract_support.hpp"
#include "nrp/protocol.hpp"
#include "nrp/runtime.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

using namespace nrp;
using namespace nrp::test;

namespace {

/// The planning service with its server on a free loopback port.
struct Host {
  std::shared_ptr<PlannerService> service;
  std::unique_ptr<PlanningServer> server;

  explicit Host(std::uint32_t max_sessions = 8) {
    ServiceConfig config;
    config.persist = false;
    config.max_sessions = max_sessions;
    Result<std::shared_ptr<PlannerService>> started = PlannerService::start(config, "");
    NRP_CHECK(started.ok());
    service = started.value();
    ServerConfig server_config;
    server_config.max_sessions = max_sessions;
    Result<std::unique_ptr<PlanningServer>> listening = PlanningServer::start(service, server_config);
    NRP_CHECK(listening.ok());
    server = std::move(listening.value());
  }
  Result<transport::Socket> raw() const { return transport::Socket::connect("127.0.0.1", server->port()); }
};

/// Answers one plan request with the result it is given.
class FalseServer {
 public:
  explicit FalseServer(PlanningResult answer) : answer_(std::move(answer)) {
    NRP_CHECK(transport::ensure_network_initialised().ok());
    const auto handle = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    NRP_CHECK(::bind(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    NRP_CHECK(::listen(handle, 1) == 0);
    socklen_t length = sizeof(address);
    NRP_CHECK(::getsockname(handle, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    port_ = ntohs(address.sin_port);
    listener_ = std::move(transport::Socket::adopt(static_cast<std::uintptr_t>(handle)).value());
    thread_ = std::thread([this, handle] {
      const auto peer = ::accept(handle, nullptr, nullptr);
      transport::Socket socket = std::move(transport::Socket::adopt(static_cast<std::uintptr_t>(peer)).value());
      const SessionId session = SessionId::from_value(5);
      const Epoch epoch = Epoch::from_value(1);
      const BootId boot = BootId::from_value(7);
      read_frame(socket);
      send(socket, encode_frame(FrameType::HELLO_ACK, 5, epoch, boot, Sequence{1},
                                encode_hello_ack(session, epoch, boot, 1, Sequence{2})));
      for (std::uint64_t sequence = 2; read_frame(socket); ++sequence) {
        send(socket, encode_frame(FrameType::PLAN_RESPONSE, 5, epoch, boot, Sequence{sequence},
                                  encode_plan_response_payload(answer_)));
      }
    });
  }
  ~FalseServer() { thread_.join(); }
  FalseServer(const FalseServer&) = delete;
  FalseServer& operator=(const FalseServer&) = delete;
  std::uint16_t port() const { return port_; }

 private:
  static void send(transport::Socket& socket, const std::vector<std::uint8_t>& bytes) {
    (void)socket.send_all(bytes.data(), bytes.size());
  }
  static bool read_frame(transport::Socket& socket) {
    std::vector<std::uint8_t> bytes(kFrameHeaderSize);
    bool eof = false;
    if (!socket.recv_exact_or_eof(bytes.data(), bytes.size(), &eof).ok() || eof) return false;
    const Result<FrameHeader> header = decode_frame_header(bytes.data(), bytes.size());
    if (!header.ok() || static_cast<FrameType>(header.value().type) == FrameType::BYE) return false;
    std::vector<std::uint8_t> payload(header.value().payload_length);
    return payload.empty() || (socket.recv_exact_or_eof(payload.data(), payload.size(), &eof).ok() && !eof);
  }

  PlanningResult answer_;
  transport::Socket listener_;
  std::uint16_t port_ = 0;
  std::thread thread_;
};

}  // namespace

NRP_TEST(contract, an_attempt_is_stored_with_the_digest_of_its_outcome) {
  const ScratchDirectory scratch;
  ServiceConfig config;
  const Result<std::shared_ptr<PlannerService>> service = PlannerService::start(config, scratch.file("store"));
  NRP_REQUIRE(service.ok());
  OneLink fabric;
  fabric.builder.set_epoch(service.value()->epoch());
  fabric.builder.set_boot(service.value()->boot());
  fabric.builder.add_action(raise_link(fabric.link));
  PlanRequest request = fabric.request();
  std::reverse(request.definition.nodes.begin(), request.definition.nodes.end());
  const Result<PlanningResult> result = service.value()->plan(request);
  NRP_REQUIRE(result.ok());
  NRP_CHECK(result.value().decision == PlanDecision::PLAN_FOUND);
  Digest stored{};
  for (const DurableRecord& record : service.value()->store()->records()) {
    if (record.type != RecordType::ATTEMPT) continue;
    CanonicalReader reader(record.payload);
    for (int field = 0; field < 4; ++field) (void)reader.u64();
    stored.hi = reader.u64();
    stored.lo = reader.u64();
  }
  NRP_CHECK_EQ(stored, result.value().request_digest);
}

NRP_TEST(contract, connections_that_never_say_hello_are_bounded) {
  const Host host(1);
  std::vector<transport::Socket> silent;
  for (int i = 0; i < 100; ++i) {
    Result<transport::Socket> socket = host.raw();
    NRP_REQUIRE(socket.ok());
    silent.push_back(std::move(socket.value()));
  }
  std::atomic<bool> refused{false};
  std::thread reader([&silent, &refused] {
    std::uint8_t first = 0;
    (void)silent.back().recv_some(&first, 1);
    refused.store(true);
  });
  const bool bounded = comes_true([&refused] { return refused.load(); });
  (void)host.server->shutdown();
  reader.join();
  NRP_CHECK(bounded);
  NRP_CHECK(host.server->stats().connections_rejected > 0);
}

NRP_TEST(contract, shutdown_does_not_wait_for_a_silent_peer) {
  const Host host;
  Result<transport::Socket> silent = host.raw();
  NRP_REQUIRE(silent.ok());
  NRP_CHECK(comes_true([&host] { return host.server->stats().connections_accepted == 1; }));
  std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the server is reading now
  std::atomic<bool> stopped{false};
  std::thread stopper([&host, &stopped] {
    (void)host.server->shutdown();
    stopped.store(true);
  });
  const bool prompt = comes_true([&stopped] { return stopped.load(); });
  silent.value().close();
  stopper.join();
  NRP_CHECK(prompt);
}

NRP_TEST(contract, a_refusal_reaches_a_peer_that_is_still_sending) {
  const Host host;
  for (int round = 0; round < 5; ++round) {
    Result<transport::Socket> socket = host.raw();
    NRP_REQUIRE(socket.ok());
    // Not a frame, and a good deal of it.
    const std::vector<std::uint8_t> noise(3u << 20, 0x41);
    NRP_CHECK(socket.value().send_all(noise.data(), noise.size()).ok());
    std::vector<std::uint8_t> header(kFrameHeaderSize);
    bool eof = false;
    const Result<std::size_t> read = socket.value().recv_exact_or_eof(header.data(), header.size(), &eof);
    NRP_REQUIRE(read.ok() && !eof);
    const Result<FrameHeader> decoded = decode_frame_header(header.data(), header.size());
    NRP_REQUIRE(decoded.ok());
    NRP_CHECK(static_cast<FrameType>(decoded.value().type) == FrameType::ERROR_FRAME);
  }
}

NRP_TEST(contract, an_answer_to_another_request_is_not_taken) {
  OneLink fabric;
  const PlanRequest request = fabric.request();
  PlanningResult other = plan_of(request);
  other.request = RequestId::from_value(999);
  const FalseServer server(other);
  ClientConfig config;
  config.port = server.port();
  const Result<std::unique_ptr<PlanningClient>> client = PlanningClient::connect(config);
  NRP_REQUIRE(client.ok());
  NRP_CHECK_EQ(static_cast<int>(client.value()->plan(request).status().code()),
               static_cast<int>(StatusCode::STATE_MISMATCH));
  // Nothing on this connection can be trusted any more.
  NRP_CHECK_EQ(static_cast<int>(client.value()->plan(request).status().code()),
               static_cast<int>(StatusCode::CLOSED));
}

NRP_TEST(contract, a_full_session_table_is_said_to_be_full) {
  const Host host(1);
  ClientConfig config;
  config.port = host.server->port();
  const Result<std::unique_ptr<PlanningClient>> first = PlanningClient::connect(config);
  NRP_REQUIRE(first.ok());
  NRP_CHECK(!PlanningClient::connect(config).ok());
  NRP_CHECK(first.value()->ping().ok());
  (void)first.value()->close();
  NRP_CHECK(comes_true([&config] { return PlanningClient::connect(config).ok(); }));
}
