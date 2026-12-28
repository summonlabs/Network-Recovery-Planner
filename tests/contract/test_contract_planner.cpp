// Contract cases of the plan search: evidence, floors, resources, proofs.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <algorithm>
#include <cstdint>
#include <string>

#include "contract/contract_support.hpp"

using namespace nrp;
using namespace nrp::test;

NRP_TEST(contract, a_cycle_no_goal_needs_proves_nothing) {
  OneLink fabric;
  fabric.builder.add_action(raise_link(fabric.link));
  const LinkId other = fabric.builder.add_link(fabric.a, fabric.b);
  const ActionId first = fabric.builder.add_action(raise_link(other));
  const ActionId second = fabric.builder.add_action(raise_link(other));
  PlanRequest request = fabric.request();
  for (ActionSpec& action : request.definition.actions) {
    if (action.id == first) action.dependencies.push_back(ActionDependency{second, 1});
    if (action.id == second) action.dependencies.push_back(ActionDependency{first, 1});
  }
  const PlanningResult result = plan_of(request);
  NRP_CHECK_EQ(std::string(to_string(result.decision)), std::string("PLAN_FOUND"));
  NRP_REQUIRE(result.plan.has_value());
  NRP_CHECK_EQ(result.plan->steps.size(), static_cast<std::size_t>(1));
}

NRP_TEST(contract, no_proof_is_given_without_the_evidence_it_assumes) {
  // Nothing raises the link, and what the only action waits for is not known.
  OneLink fabric;
  const LinkId unseen = fabric.builder.add_link(fabric.a, fabric.b);
  const LinkId other = fabric.builder.add_link(fabric.a, fabric.b);
  ActionSpec action = raise_link(other);
  action.preconditions.push_back(Precondition{PreconditionKind::LINK_OPERATIONAL, subject_of(unseen), 0});
  fabric.builder.add_action(action);
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
}

NRP_TEST(contract, a_restored_resource_is_not_known_to_be_available) {
  OneLink fabric;
  const ResourceId spare = fabric.builder.add_resource(ResourceKind::CONSUMABLE, 2, 0);
  fabric.builder.observe_resource_restored(spare, false);
  ActionSpec action = raise_link(fabric.link);
  action.resource_uses.push_back(ResourceUse{spare, 1});
  fabric.builder.add_action(action);
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
  fabric.builder.observe_resource_available(spare, 1);
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("PLAN_FOUND"));
}

NRP_TEST(contract, an_available_resource_is_not_known_to_be_unrestored) {
  FabricBuilder builder;
  const ResourceId spare = builder.add_resource(ResourceKind::CONSUMABLE, 2, 0);
  builder.observe_resource_available(spare, 2);
  GoalSpec goal;
  goal.kind = GoalKind::RESOURCE_RESTORED;
  goal.subject = subject_of(spare);
  goal.value = 1;
  builder.add_goal(goal);
  NRP_CHECK_EQ(decision_of(builder.build()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
  builder.observe_resource_restored(spare, false);
  NRP_CHECK_EQ(decision_of(builder.build()), std::string("PROVEN_INFEASIBLE"));
}

NRP_TEST(contract, a_third_voice_does_not_settle_a_contradiction) {
  OneLink fabric(false);
  const auto say = [&fabric](std::uint64_t source, bool up, std::uint64_t sequence) {
    fabric.builder.observe(EvidenceKind::LINK_OPERATIONAL, subject_of(fabric.link), up ? 1 : 0, kGeneration,
                           sequence, TrustLabel::SYNTHETIC, AuthorityDomain::FABRIC_STATE,
                           AuthorityId::from_value(source));
  };
  say(1, true, 10);
  say(2, false, 10);
  say(3, true, 10);
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
  say(4, true, 3);  // older than the contradiction
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
  say(5, true, 11);
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("PLAN_FOUND"));
}

NRP_TEST(contract, a_fence_revokes_the_generations_before_the_one_it_names) {
  OneLink fabric;
  fabric.builder.add_action(raise_link(fabric.link));
  PlanRequest request = fabric.request();
  Fence fence;
  fence.epoch = request.coordinator_epoch;
  fence.boot = request.boot;
  fence.domain = AuthorityDomain::FABRIC_STATE;
  fence.minimum_generation = Generation{kGeneration};
  request.fences = {fence};
  NRP_CHECK_EQ(decision_of(request), std::string("PLAN_FOUND"));
  request.fences[0].minimum_generation = Generation{kGeneration + 1};
  NRP_CHECK_EQ(decision_of(request), std::string("REJECTED_FENCED"));
}

NRP_TEST(contract, no_service_pays_for_the_floor_of_another) {
  OneLink fabric;
  const ServiceId loses = fabric.builder.add_service(1, 1, 2, true);
  const ServiceId gains = fabric.builder.add_service(2, 2, 2, true);
  fabric.builder.observe_service(loses, 1);
  fabric.builder.observe_service(gains, 0);
  ActionSpec action = raise_link(fabric.link);
  action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(loses), -1});
  action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(gains), 1});
  fabric.builder.add_action(action);
  const PlanRequest request = fabric.request();
  NRP_CHECK_EQ(decision_of(request), std::string("PROVEN_INFEASIBLE"));
  NRP_CHECK(!reference_solve(request, ReferenceLimits{}).plan_found);
}

NRP_TEST(contract, an_action_uses_no_more_than_there_is) {
  for (const ResourceKind kind : {ResourceKind::CONSUMABLE, ResourceKind::REUSABLE}) {
    OneLink fabric;
    const ResourceId crew = fabric.builder.add_resource(kind, 3, 1);
    fabric.builder.observe_resource_available(crew, 3);
    ActionSpec action = raise_link(fabric.link);
    action.resource_uses = {ResourceUse{crew, 2}, ResourceUse{crew, 2}};
    fabric.builder.add_action(action);
    const PlanRequest request = fabric.request();
    NRP_CHECK_EQ(decision_of(request), std::string("PROVEN_INFEASIBLE"));
    NRP_CHECK(!reference_solve(request, ReferenceLimits{}).plan_found);
  }
}

NRP_TEST(contract, an_effect_leaves_what_its_action_uses) {
  OneLink fabric;
  const ResourceId spare = fabric.builder.add_resource(ResourceKind::CONSUMABLE, 3, 0);
  fabric.builder.observe_resource_available(spare, 3);
  ActionSpec action = raise_link(fabric.link);
  action.effects.push_back(Effect{EffectKind::SET_RESOURCE_AVAILABLE, subject_of(spare), 1});
  action.resource_uses.push_back(ResourceUse{spare, 2});
  fabric.builder.add_action(action);
  const PlanRequest request = fabric.request();
  NRP_CHECK_EQ(decision_of(request), std::string("PROVEN_INFEASIBLE"));
  NRP_CHECK(!reference_solve(request, ReferenceLimits{}).plan_found);
}

NRP_TEST(contract, durations_that_cannot_be_added_prove_nothing) {
  OneLink fabric;
  const LinkId second = fabric.builder.add_link(fabric.a, fabric.b);
  fabric.builder.observe_link(second, false);
  fabric.builder.add_goal(link_goal(second));
  for (const LinkId link : {fabric.link, second}) {
    ActionSpec action = raise_link(link);
    action.duration_ticks = UINT64_MAX;
    fabric.builder.add_action(action);
  }
  NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_SEARCH_LIMIT"));
}

NRP_TEST(contract, a_step_blocked_by_missing_evidence_is_not_impossible) {
  {
    OneLink fabric;
    const ResourceId spare = fabric.builder.add_resource(ResourceKind::CONSUMABLE, 3, 0);
    ActionSpec action = raise_link(fabric.link);
    action.resource_uses.push_back(ResourceUse{spare, 1});
    fabric.builder.add_action(action);
    const PlanningResult result = plan_of(fabric.request());
    NRP_CHECK_EQ(std::string(to_string(result.decision)), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
    NRP_CHECK_EQ(result.unresolved_subjects.size(), static_cast<std::size_t>(1));
  }
  {
    OneLink fabric;
    const ServiceId service = fabric.builder.add_service(1, 1, 2, true);
    ActionSpec action = raise_link(fabric.link);
    action.effects.push_back(Effect{EffectKind::SERVICE_REACHABLE_DELTA, subject_of(service), 1});
    fabric.builder.add_action(action);
    NRP_CHECK_EQ(decision_of(fabric.request()), std::string("INDETERMINATE_INCOMPLETE_EVIDENCE"));
  }
}

NRP_TEST(contract, a_goal_that_is_met_is_not_out_of_reach) {
  FabricBuilder builder;
  const NodeId a = builder.add_node();
  const LinkId link = builder.add_link(a, builder.add_node());
  builder.observe_link(link, true);
  builder.add_goal(link_goal(link, 5));  // any number above zero asks for "operational"
  NRP_CHECK_EQ(decision_of(builder.build()), std::string("PLAN_FOUND"));
}

NRP_TEST(contract, the_digest_does_not_depend_on_the_order_of_the_input) {
  OneLink fabric;
  PlanRequest request = fabric.request();
  Fence fence;
  fence.epoch = request.coordinator_epoch;
  fence.boot = request.boot;
  fence.reason = "first";
  request.fences.push_back(fence);
  fence.reason = "second";
  request.fences.push_back(fence);
  EvidenceFact twin = request.evidence.facts[0];
  twin.label = TrustLabel::REAL;
  request.evidence.facts.push_back(twin);
  PlanRequest turned = request;
  std::reverse(turned.fences.begin(), turned.fences.end());
  std::reverse(turned.evidence.facts.begin(), turned.evidence.facts.end());
  NRP_CHECK_EQ(plan_of(request).request_digest, plan_of(turned).request_digest);
}
