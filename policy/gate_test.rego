# Tests for the promotion gate. Run: opa test policy/ -v
#
# These pin the gate's BEHAVIOUR, not its wording, except where a specific phrase is the
# thing being asserted. A policy change that quietly starts admitting untested or
# vulnerable artifacts has to break one of these.
package lab.gate_test

import rego.v1

import data.lab.gate

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

TREE := "cdf64f3babc1f9530dac13c7478127df15027510"

stage_input(stage, evidence) := {
	"stage": stage,
	"manifest": "tlv00-docker-dev-local/ledger-api/cdf64f3babc1-10/manifest.json",
	"expected_tree": TREE,
	"evidence": evidence,
}

# The real predicate pr.yml attests (5 tests, all passing).
passing_tests := {
	"kind": "unit-test",
	"verified": true,
	"signer": "tlv00-signer",
	"predicate": {"tool": "node:test", "tests": 5, "passed": 5, "failed": 0, "skipped": 0},
}

# The real predicate the scan step attests (no findings).
clean_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "tlv00-signer",
	"predicate": {"tool": "jfrog-xray", "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
}

build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "tlv00-signer",
	"predicate": {"signatureVerified": true, "tree": TREE},
}

unit_test_with(predicate) := {
	"kind": "unit-test",
	"verified": true,
	"signer": "tlv00-signer",
	"predicate": predicate,
}

scan_with(predicate) := {
	"kind": "security-scan",
	"verified": true,
	"signer": "tlv00-signer",
	"predicate": predicate,
}

# ---------------------------------------------------------------------------
# DEV: requires unit-test evidence that reports a real pass
# ---------------------------------------------------------------------------

test_dev_allows_the_evidence_pr_yml_actually_produces if {
	gate.allow with input as stage_input("DEV", [build_identity, passing_tests])
}

test_dev_denies_when_unit_test_evidence_is_absent if {
	deny := gate.deny with input as stage_input("DEV", [build_identity, clean_scan])
	deny == {"DEV promotion requires signature-verified 'unit-test' evidence on the artifact, and the platform has none"}
}

test_dev_denies_when_no_evidence_at_all if {
	not gate.allow with input as stage_input("DEV", [])
}

# An unverified record must count as absent, never as a pass.
test_dev_denies_unverified_unit_test if {
	unverified := json.patch(passing_tests, [{"op": "replace", "path": "/verified", "value": false}])
	deny := gate.deny with input as stage_input("DEV", [unverified])
	deny == {"DEV promotion requires signature-verified 'unit-test' evidence on the artifact, and the platform has none"}
}

test_dev_denies_failed_tests if {
	deny := gate.deny with input as stage_input("DEV", [unit_test_with({"tests": 5, "passed": 3, "failed": 2})])
	deny == {"the 'unit-test' evidence reports 2 failed test(s): this artifact did not pass its tests"}
}

test_dev_denies_a_report_with_no_tests if {
	deny := gate.deny with input as stage_input("DEV", [unit_test_with({"tests": 0, "passed": 0, "failed": 0})])
	deny == {"the 'unit-test' evidence reports 0 tests: that is not evidence that this artifact was tested"}
}

# tests > 0 and failed == 0 would both hold here: only passed > 0 catches it.
test_dev_denies_when_every_test_was_skipped if {
	deny := gate.deny with input as stage_input("DEV", [unit_test_with({"tests": 5, "passed": 0, "failed": 0, "skipped": 5})])
	deny == {"the 'unit-test' evidence reports 5 test(s) but none passed: nothing was actually verified"}
}

# The gate must not guess at a predicate it cannot read.
test_dev_denies_predicate_without_the_numbers if {
	deny := gate.deny with input as stage_input("DEV", [unit_test_with({"tool": "node:test"})])
	count(deny) == 3
	every msg in deny {
		contains(msg, "unusable")
	}
}

test_dev_denies_counts_that_are_strings_not_numbers if {
	deny := gate.deny with input as stage_input("DEV", [unit_test_with({"tests": "5", "passed": "5", "failed": "0"})])
	count(deny) == 3
}

# A clean record must not be able to drown out a bad one of the same kind.
test_dev_denies_when_one_of_two_unit_test_records_failed if {
	failing := unit_test_with({"tests": 5, "passed": 4, "failed": 1})
	deny := gate.deny with input as stage_input("DEV", [passing_tests, failing])
	deny == {"the 'unit-test' evidence reports 1 failed test(s): this artifact did not pass its tests"}
}

# DEV is gated on tests, so a scan finding must not block it - that is STAGING's job.
test_dev_ignores_scan_findings if {
	gate.allow with input as stage_input("DEV", [passing_tests, scan_with({"critical": 9, "total": 9})])
}

# ---------------------------------------------------------------------------
# STAGING: requires a scan with no critical findings
# ---------------------------------------------------------------------------

test_staging_allows_the_evidence_the_scan_step_produces if {
	gate.allow with input as stage_input("STAGING", [build_identity, passing_tests, clean_scan])
}

test_staging_denies_when_scan_evidence_is_absent if {
	deny := gate.deny with input as stage_input("STAGING", [build_identity, passing_tests])
	deny == {"STAGING promotion requires signature-verified 'security-scan' evidence on the artifact, and the platform has none"}
}

test_staging_denies_critical_findings if {
	deny := gate.deny with input as stage_input("STAGING", [scan_with({"critical": 2, "high": 7, "total": 9})])
	deny == {"the 'security-scan' evidence reports 2 critical vulnerability(ies): STAGING promotion requires none"}
}

# The chosen threshold is critical-only: high findings are recorded, not blocking.
test_staging_allows_high_findings_without_criticals if {
	gate.allow with input as stage_input("STAGING", [scan_with({"critical": 0, "high": 4, "total": 4})])
}

test_staging_denies_scan_missing_the_critical_count if {
	deny := gate.deny with input as stage_input("STAGING", [scan_with({"high": 1, "total": 1})])
	deny == {"the 'security-scan' evidence on this artifact is unusable: its predicate has no numeric 'critical' field, so the gate cannot tell what it reports"}
}

# Deliberate, per the gate's spec: STAGING asserts the scan only. The branch flow is what
# puts the test requirement in front of it, because staging is reached through dev.
# Change this test if STAGING should re-assert the DEV requirements.
test_staging_does_not_assert_unit_test_content if {
	gate.allow with input as stage_input("STAGING", [clean_scan, unit_test_with({"tests": 5, "passed": 0, "failed": 5})])
}

# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------

test_unknown_stage_is_denied_even_with_perfect_evidence if {
	deny := gate.deny with input as stage_input("PROD", [build_identity, passing_tests, clean_scan])
	deny == {"no promotion policy is defined for stage 'PROD'"}
}

test_allow_is_false_whenever_there_is_any_deny_reason if {
	every stage in ["DEV", "STAGING", "PROD"] {
		not gate.allow with input as stage_input(stage, [])
	}
}
