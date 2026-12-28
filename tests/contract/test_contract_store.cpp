// Contract cases of the durable store.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "contract/contract_support.hpp"
#include "nrp/persistence.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

using namespace nrp;
using namespace nrp::test;

namespace {

using Store = std::unique_ptr<DurableStore>;

const std::vector<std::uint8_t> kPayload(100, 0x5a);

Store open_store(const std::string& path, const OpenOptions& options = {}) {
  Result<Store> opened = DurableStore::open(path, options);
  NRP_CHECK_MSG(opened.ok(), opened.status().to_string());
  return opened.ok() ? std::move(opened.value()) : nullptr;
}

std::size_t count_of(const Store& store, RecordType type) {
  return static_cast<std::size_t>(std::count_if(store->records().begin(), store->records().end(),
                                                [type](const DurableRecord& record) { return record.type == type; }));
}

std::vector<std::uint8_t> bytes_of(const std::string& path) {
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(std::filesystem::file_size(path)));
  std::FILE* file = std::fopen(path.c_str(), "rb");
  if (file == nullptr) return {};
  const std::size_t read = std::fread(bytes.data(), 1, bytes.size(), file);
  std::fclose(file);
  bytes.resize(read);
  return bytes;
}

}  // namespace

NRP_TEST(contract, a_journal_never_grows_beyond_what_is_read) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  OpenOptions options;
  options.limits.max_journal_bytes = 1000;
  std::size_t written = 0;
  {
    const Store store = open_store(path, options);
    NRP_REQUIRE(store != nullptr);
    while (written < 50 && store->append(RecordType::POLICY, kPayload, nullptr).ok()) ++written;
    NRP_CHECK_EQ(static_cast<int>(store->append(RecordType::POLICY, kPayload, nullptr).code()),
                 static_cast<int>(StatusCode::EXHAUSTED));
  }
  options.limits.max_journal_bytes = 1000 + 200;  // room for the boot record of this incarnation
  NRP_CHECK(std::filesystem::file_size(path) <= 1000);
  const Store store = open_store(path, options);
  NRP_REQUIRE(store != nullptr);
  NRP_CHECK_EQ(count_of(store, RecordType::POLICY), written);
}

NRP_TEST(contract, a_snapshot_never_grows_beyond_what_is_read) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  OpenOptions options;
  options.limits.max_journal_bytes = 1000;
  std::size_t written = 0;
  {
    const Store store = open_store(path, options);
    NRP_REQUIRE(store != nullptr);
    for (; written < 20; ++written) {
      if (!store->append(RecordType::POLICY, kPayload, nullptr).ok()) break;
      (void)store->commit_snapshot();
    }
  }
  NRP_CHECK(std::filesystem::file_size(path + ".snapshot") <= 1000);
  options.limits.max_journal_bytes = 4000;
  const Store store = open_store(path, options);
  NRP_REQUIRE(store != nullptr);
  NRP_CHECK_EQ(count_of(store, RecordType::POLICY), written);
}

NRP_TEST(contract, a_restart_fences_every_record_once) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    NRP_CHECK(store->append(RecordType::ATTEMPT, kPayload, nullptr).ok());
  }
  for (int restart = 0; restart < 5; ++restart) {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    NRP_CHECK_EQ(store->recovery().fenced_dynamic_records, 1u);
    NRP_CHECK_EQ(count_of(store, RecordType::FENCE), static_cast<std::size_t>(1));
  }
}

NRP_TEST(contract, a_record_keeps_the_epoch_it_was_written_under) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  open_store(path).reset();
  {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    NRP_CHECK(store->commit_snapshot().ok());
  }
  const std::vector<std::uint8_t> snapshot = bytes_of(path + ".snapshot");
  NRP_REQUIRE(snapshot.size() > kSnapshotHeaderSize + kRecordHeaderSize);
  // The boot record of the first incarnation, its epoch at byte 20 of the record header.
  NRP_CHECK_EQ(static_cast<int>(snapshot[kSnapshotHeaderSize + 20]), 1);
}

NRP_TEST(contract, two_incarnations_never_hold_one_store) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  Store first = open_store(path);
  NRP_REQUIRE(first != nullptr);
  NRP_CHECK_EQ(static_cast<int>(DurableStore::open(path, OpenOptions{}).status().code()),
               static_cast<int>(StatusCode::CONFLICT));
  NRP_CHECK(first->append(RecordType::POLICY, kPayload, nullptr).ok());
  const std::uint64_t epoch = first->epoch().value();
  first.reset();
  const Store second = open_store(path);
  NRP_REQUIRE(second != nullptr);
  NRP_CHECK_EQ(second->epoch().value(), epoch + 1);
}

NRP_TEST(contract, no_store_is_created_unasked) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  OpenOptions options;
  options.create_if_missing = false;
  NRP_CHECK_EQ(static_cast<int>(DurableStore::open(path, options).status().code()),
               static_cast<int>(StatusCode::NOT_FOUND));
  NRP_CHECK(!std::filesystem::exists(path));
  open_store(path).reset();
  NRP_CHECK(open_store(path, options) != nullptr);
}

NRP_TEST(contract, what_could_not_be_read_back_is_not_written) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    Fence fence;
    fence.reason = std::string(200, 'r');
    NRP_CHECK(!store->record_fence(fence).ok());
    NRP_CHECK(!store->append(RecordType::FENCE, {1, 2, 3}, nullptr).ok());
    NRP_CHECK(!store->append(RecordType::BOOT, {1, 2, 3}, nullptr).ok());
    fence.reason = std::string(128, 'r');
    NRP_CHECK(store->record_fence(fence).ok());
  }
  const Store store = open_store(path);
  NRP_REQUIRE(store != nullptr);
  NRP_CHECK_EQ(store->fences().size(), static_cast<std::size_t>(1));
}

NRP_TEST(contract, a_plan_record_matches_its_own_digest) {
  TeachingFabric fabric;
  const PlanningResult result = plan_of(fabric.request());
  NRP_REQUIRE(result.plan.has_value());
  NRP_CHECK(decode_plan_record(encode_plan_record(*result.plan)).ok());
  RecoveryPlan altered = *result.plan;
  altered.objective[6] += 1;
  NRP_CHECK(!decode_plan_record(encode_plan_record(altered)).ok());
}

#ifdef _WIN32
namespace {

HANDLE share(const std::string& path) {
  return CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, nullptr);
}

}  // namespace

NRP_TEST(contract, nothing_of_a_failed_append_stays) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    const auto end = static_cast<DWORD>(std::filesystem::file_size(path));
    const HANDLE file = share(path);
    NRP_REQUIRE(file != INVALID_HANDLE_VALUE);
    // The whole blocks of a large record go out in one write, its last bytes in a second one,
    // and only that one meets the lock.
    NRP_CHECK(LockFile(file, end + 48 * 4096, 0, 1u << 20, 0) != 0);
    NRP_CHECK(!store->append(RecordType::POLICY, std::vector<std::uint8_t>(200000, 0x33), nullptr).ok());
    UnlockFile(file, end + 48 * 4096, 0, 1u << 20, 0);
    CloseHandle(file);
    NRP_CHECK(store->append(RecordType::POLICY, kPayload, nullptr).ok());
  }
  const Store store = open_store(path);
  NRP_REQUIRE(store != nullptr);
  NRP_CHECK(!store->recovery().torn_tail_recovered);
  NRP_CHECK_EQ(count_of(store, RecordType::POLICY), static_cast<std::size_t>(1));
}

NRP_TEST(contract, a_journal_that_cannot_be_reset_fails_no_snapshot) {
  const ScratchDirectory scratch;
  const std::string path = scratch.file("store");
  {
    const Store store = open_store(path);
    NRP_REQUIRE(store != nullptr);
    NRP_CHECK(store->append(RecordType::POLICY, kPayload, nullptr).ok());
    // A file with a mapped view cannot be cut.
    const HANDLE file = share(path);
    NRP_REQUIRE(file != INVALID_HANDLE_VALUE);
    const HANDLE mapping = CreateFileMappingA(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    NRP_CHECK(view != nullptr);
    NRP_CHECK(store->commit_snapshot().ok());
    NRP_CHECK(store->append(RecordType::POLICY, kPayload, nullptr).ok());
    UnmapViewOfFile(view);
    CloseHandle(mapping);
    CloseHandle(file);
  }
  const Store store = open_store(path);
  NRP_REQUIRE(store != nullptr);
  NRP_CHECK_EQ(count_of(store, RecordType::POLICY), static_cast<std::size_t>(2));
}
#endif
