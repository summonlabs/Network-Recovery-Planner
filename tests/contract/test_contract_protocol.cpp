// Contract cases of the payload codecs.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <cstdint>
#include <string>

#include "contract/contract_support.hpp"
#include "nrp/protocol.hpp"

using namespace nrp;
using namespace nrp::test;

NRP_TEST(contract, a_cycle_through_every_action_can_be_sent) {
  const ProtocolLimits limits;
  PlanningResult result;
  result.decision = PlanDecision::PROVEN_INFEASIBLE;
  InfeasibilityCertificate certificate;
  certificate.kind = ProofKind::DEPENDENCY_CYCLE;
  for (std::uint64_t id = 1; id <= limits.model.max_actions; ++id) {
    certificate.cycle.push_back(ActionId::from_value(id));
  }
  certificate.cycle.push_back(ActionId::from_value(1));  // back where it began
  result.certificate = certificate;
  const Result<PlanningResult> decoded = decode_plan_response_payload(encode_plan_response_payload(result), limits);
  NRP_REQUIRE(decoded.ok());
  NRP_REQUIRE(decoded.value().certificate.has_value());
  NRP_CHECK_EQ(decoded.value().certificate->cycle.size(), certificate.cycle.size());
}

NRP_TEST(contract, a_report_with_many_findings_can_be_read) {
  ValidationReport report;
  for (std::uint32_t step = 0; step < 2000; ++step) {
    ValidationFinding finding;
    finding.code = ReasonCode::VALIDATION_ORDERING_VIOLATION;
    finding.step_index = step;
    report.findings.push_back(finding);
  }
  const Result<ValidationReport> decoded = decode_validate_response_payload(encode_validate_response_payload(report));
  NRP_REQUIRE(decoded.ok());
  NRP_CHECK(!decoded.value().valid);
  NRP_CHECK(decoded.value().findings.size() >= 100);
  NRP_CHECK(decoded.value().findings.back().text.find("not listed") != std::string::npos);
}
