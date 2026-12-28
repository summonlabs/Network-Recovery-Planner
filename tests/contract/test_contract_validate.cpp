// Contract cases of the independent validator and the reference solver.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <cstdint>
#include <string>
#include <utility>

#include "contract/contract_support.hpp"

using namespace nrp;
using namespace nrp::test;

namespace {

/// Binds a plan to a request it was not made for, as a forger would.
RecoveryPlan rebound(RecoveryPlan plan, const PlanRequest& request) {
  plan.request_digest = request.digest();
  plan.definition_digest = request.definition.digest();
  plan.evidence_digest = request.evidence.digest();
  plan.authority_digest = request.authority.digest();
  plan.policy_digest = request.policy.digest();
  plan.plan_digest = plan.compute_digest();
  return plan;
}

InfeasibilityCertificate certificate_for(const PlanRequest& request, ProofKind kind) {
  InfeasibilityCertificate certificate;
  certificate.kind = kind;
  certificate.request_digest = request.digest();
  certificate.policy_digest = request.policy.digest();
  certificate.nodes_expanded = 1;
  certificate.assumptions.push_back("stated");
  return certificate;
}

}  // namespace

NRP_TEST(contract, a_bound_that_does_not_follow_is_no_proof) {
  FabricBuilder builder;
  const ServiceId service = builder.add_service(0, 2, 2, false);
  builder.observe_service(service, 0);
  ActionSpec action;
  action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(service), 1});
  action.max_occurrences = 2;
  builder.add_action(action);
  GoalSpec goal;
  goal.kind = GoalKind::SERVICE_REACHABLE_AT_LEAST;
  goal.subject = subject_of(service);
  goal.value = 2;
  builder.add_goal(goal);
  PlanRequest request = builder.build();
  InfeasibilityCertificate certificate = certificate_for(request, ProofKind::GOAL_UPPER_BOUND);
  certificate.unreachable_subject = subject_of(service);
  certificate.unreachable_value = 1;
  certificate.required_value = 2;
  NRP_CHECK(!validate_certificate(request, certificate).valid);
  // With a single execution the same bound is the truth.
  request.definition.actions[0].max_occurrences = 1;
  certificate.request_digest = request.digest();
  NRP_CHECK(validate_certificate(request, certificate).valid);
}

NRP_TEST(contract, a_cycle_that_cuts_off_no_goal_is_no_proof) {
  OneLink fabric;
  fabric.builder.add_action(raise_link(fabric.link));
  const LinkId other = fabric.builder.add_link(fabric.a, fabric.b);
  const ActionId first = fabric.builder.add_action(raise_link(other));
  const ActionId second = fabric.builder.add_action(raise_link(other));
  PlanRequest request = fabric.request();
  request.definition.actions[1].dependencies.push_back(ActionDependency{second, 1});
  request.definition.actions[2].dependencies.push_back(ActionDependency{first, 1});
  InfeasibilityCertificate certificate = certificate_for(request, ProofKind::DEPENDENCY_CYCLE);
  certificate.cycle = {first, second, first};
  certificate.unreachable_subject = subject_of(fabric.link);
  certificate.required_value = 1;
  NRP_CHECK(!validate_certificate(request, certificate).valid);
}

NRP_TEST(contract, no_proof_stands_on_an_unknown_supply) {
  OneLink fabric;
  const ResourceId spare = fabric.builder.add_resource(ResourceKind::CONSUMABLE, 3, 0);
  ActionSpec action = raise_link(fabric.link);
  action.resource_uses.push_back(ResourceUse{spare, 1});
  fabric.builder.add_action(action);
  const PlanRequest request = fabric.request();
  NRP_CHECK(!validate_certificate(request, certificate_for(request, ProofKind::EXHAUSTIVE_SEARCH)).valid);
}

NRP_TEST(contract, the_ticks_of_a_plan_follow_from_its_durations) {
  OneLink fabric;
  ActionSpec action = raise_link(fabric.link);
  action.duration_ticks = 4;
  fabric.builder.add_action(action);
  const PlanRequest request = fabric.request();
  const PlanningResult result = plan_of(request);
  NRP_REQUIRE(result.plan.has_value());
  NRP_CHECK(validate_plan(request, *result.plan).valid);
  RecoveryPlan forged = *result.plan;
  forged.steps[0].start_tick = 100;
  forged.steps[0].end_tick = 101;
  forged.plan_digest = forged.compute_digest();
  NRP_CHECK(!validate_plan(request, forged).valid);
}

NRP_TEST(contract, holds_are_added_up_without_wrapping) {
  OneLink fabric;
  const LinkId second = fabric.builder.add_link(fabric.a, fabric.b);
  fabric.builder.observe_link(second, false);
  fabric.builder.add_goal(link_goal(second));
  const ResourceId crew = fabric.builder.add_resource(ResourceKind::REUSABLE, UINT32_MAX, 1);
  for (const LinkId link : {fabric.link, second}) {
    ActionSpec action = raise_link(link);
    action.resource_uses.push_back(ResourceUse{crew, 4000000000u});
    fabric.builder.add_action(action);
  }
  PlanRequest request = fabric.request();
  const PlanningResult result = plan_of(request);
  NRP_REQUIRE(result.plan.has_value());
  // Held over the next step as well, both together are more than there is.
  request.definition.resources[0].hold_steps = 4;
  NRP_CHECK(!validate_plan(request, rebound(*result.plan, request)).valid);
  NRP_CHECK(!reference_check_sequence(request, result.plan->encoding()));
}

NRP_TEST(contract, a_floor_is_checked_for_each_service) {
  OneLink fabric;
  const ServiceId loses = fabric.builder.add_service(0, 1, 2, true);
  const ServiceId gains = fabric.builder.add_service(2, 2, 2, true);
  fabric.builder.observe_service(loses, 1);
  fabric.builder.observe_service(gains, 0);
  ActionSpec action = raise_link(fabric.link);
  action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(loses), -1});
  action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(gains), 1});
  fabric.builder.add_action(action);
  PlanRequest request = fabric.request();
  const PlanningResult result = plan_of(request);
  NRP_REQUIRE(result.plan.has_value());
  request.definition.services[0].required_reachable = 1;
  NRP_CHECK(!validate_plan(request, rebound(*result.plan, request)).valid);
}

NRP_TEST(contract, a_plan_under_a_revoked_generation_is_invalid) {
  OneLink fabric;
  fabric.builder.add_action(raise_link(fabric.link));
  PlanRequest request = fabric.request();
  const PlanningResult result = plan_of(request);
  NRP_REQUIRE(result.plan.has_value());
  Fence fence;
  fence.epoch = request.coordinator_epoch;
  fence.boot = request.boot;
  fence.minimum_generation = Generation{kGeneration + 1};
  request.fences.push_back(fence);
  NRP_CHECK(!validate_plan(request, rebound(*result.plan, request)).valid);
}

NRP_TEST(contract, a_disputed_subject_binds_no_evidence) {
  OneLink fabric;
  const LinkId disputed = fabric.builder.add_link(fabric.a, fabric.b);
  fabric.builder.observe_link(disputed, true);
  fabric.builder.observe_link(disputed, false);
  fabric.builder.add_action(raise_link(disputed));
  ActionSpec action = raise_link(fabric.link);
  action.preconditions.push_back(Precondition{PreconditionKind::LINK_OPERATIONAL, subject_of(disputed), 0});
  fabric.builder.add_action(action);
  const PlanRequest request = fabric.request();
  const PlanningResult result = plan_of(request);
  NRP_REQUIRE(result.plan.has_value());
  NRP_CHECK_EQ(result.plan->steps.size(), static_cast<std::size_t>(2));
  NRP_CHECK(validate_plan(request, *result.plan).valid);
}

NRP_TEST(contract, the_reference_solver_counts_only_admissible_facts) {
  OneLink fabric(false);
  fabric.builder.observe(EvidenceKind::LINK_OPERATIONAL, subject_of(fabric.link), 1, kGeneration, 10);
  fabric.builder.observe(EvidenceKind::LINK_OPERATIONAL, subject_of(fabric.link), 0, kGeneration - 1, 11);
  const PlanRequest request = fabric.request();
  NRP_CHECK_EQ(decision_of(request), std::string("PLAN_FOUND"));
  NRP_CHECK(reference_solve(request, ReferenceLimits{}).plan_found);
}

NRP_TEST(contract, the_reference_solver_adds_costs_without_wrapping) {
  OneLink fabric;
  const LinkId second = fabric.builder.add_link(fabric.a, fabric.b);
  fabric.builder.observe_link(second, false);
  fabric.builder.add_goal(link_goal(second));
  for (const LinkId link : {fabric.link, second}) {
    ActionSpec action = raise_link(link);
    action.cost_units = UINT64_MAX;
    fabric.builder.add_action(action);
  }
  NRP_CHECK(!reference_solve(fabric.request(), ReferenceLimits{}).plan_found);
}
