// Shared pieces of the contract cases.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#ifndef NRP_TEST_CONTRACT_SUPPORT_HPP
#define NRP_TEST_CONTRACT_SUPPORT_HPP

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

#include "nrp/planner.hpp"
#include "nrp/reference_solver.hpp"
#include "nrp/validate.hpp"
#include "support/fixture.hpp"
#include "support/test_support.hpp"

namespace nrp::test {

/// A directory of its own for one case, removed at the end.
class ScratchDirectory {
 public:
  ScratchDirectory() {
    static std::atomic<unsigned> counter{0};
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    path_ = std::filesystem::temp_directory_path() /
            ("nrp-contract-" + std::to_string(stamp) + "-" + std::to_string(counter.fetch_add(1)));
    std::filesystem::create_directories(path_);
  }
  ~ScratchDirectory() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  ScratchDirectory(const ScratchDirectory&) = delete;
  ScratchDirectory& operator=(const ScratchDirectory&) = delete;
  std::string file(const std::string& name) const { return (path_ / name).string(); }

 private:
  std::filesystem::path path_;
};

inline ActionSpec raise_link(LinkId link) {
  ActionSpec action;
  action.effects.push_back(Effect{EffectKind::SET_LINK_OPERATIONAL, subject_of(link), 1});
  return action;
}

inline GoalSpec link_goal(LinkId link, std::uint64_t value = 1) {
  GoalSpec goal;
  goal.kind = GoalKind::LINK_OPERATIONAL;
  goal.subject = subject_of(link);
  goal.value = value;
  return goal;
}

/// Two nodes and one link that is down and has to come up.
struct OneLink {
  FabricBuilder builder;
  NodeId a = builder.add_node();
  NodeId b = builder.add_node();
  LinkId link = builder.add_link(a, b);

  explicit OneLink(bool observed = true) {
    builder.add_goal(link_goal(link));
    if (observed) builder.observe_link(link, false);
  }
  PlanRequest request(std::uint64_t steps = 6) const {
    return builder.build(RequestId::from_value(1), AttemptId::from_value(1), fixture_policy(steps));
  }
};

inline PlanningResult plan_of(const PlanRequest& request) { return Planner().plan(request); }

inline std::string decision_of(const PlanRequest& request) { return to_string(plan_of(request).decision); }

/// Whether the condition comes true. The wait only bounds a failure.
template <class Condition>
bool comes_true(Condition condition) {
  for (int i = 0; i < 1000; ++i) {
    if (condition()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return false;
}

}  // namespace nrp::test

#endif  // NRP_TEST_CONTRACT_SUPPORT_HPP
