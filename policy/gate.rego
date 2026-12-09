# Promotion gate: which evidence must be ON THE ARTIFACT before it may enter a stage,
# and what that evidence has to SAY.
#
# Input (built by scripts/gate/collect.sh from the platform, not from CI):
#   { stage, manifest, expected_tree, evidence: [ {kind, verified, signer, predicate} ] }
#
# deny is a SET of human-readable reasons; allow only when that set is empty, so anything
# the policy does not explicitly permit is a deny.
package lab.gate

import rego.v1

# The evidence each stage requires. An unlisted stage is denied by the rule below.
required := {
	"DEV": {"unit-test"},
	"STAGING": {"security-scan"},
}

# Numeric predicate fields the gate must be able to read before it can judge a kind.
# A required record whose predicate lacks one of these is unusable, not acceptable.
content_fields := {
	"unit-test": {"tests", "failed", "passed"},
	"security-scan": {"critical"},
}

# Only evidence the PLATFORM could verify the signature of counts at all.
# An unsigned or unverifiable record is treated as if it were not there.
verified_of(kind) := [e |
	some e in input.evidence
	e.verified == true
	e.kind == kind
]

verified_kinds contains kind if {
	some e in input.evidence
	e.verified == true
	kind := e.kind
}

# A numeric predicate field; undefined when the field is absent or not a number.
num(predicate, field) := value if {
	value := predicate[field]
	is_number(value)
}

# ---------------------------------------------------------------------------
# Is the required evidence there at all?
# ---------------------------------------------------------------------------

deny contains msg if {
	some kind in required[input.stage]
	not kind in verified_kinds
	msg := sprintf("%s promotion requires signature-verified '%s' evidence on the artifact, and the platform has none", [input.stage, kind])
}

# Fail closed: a stage with no policy is not promotable.
deny contains msg if {
	not input.stage in object.keys(required)
	msg := sprintf("no promotion policy is defined for stage '%s'", [input.stage])
}

# ---------------------------------------------------------------------------
# Can the gate read what the evidence says?
# ---------------------------------------------------------------------------

# Checked for EVERY verified record of a required kind: one malformed record is enough
# to deny, so a usable record cannot be used to drown out a broken one.
deny contains msg if {
	some kind in required[input.stage]
	some field in content_fields[kind]
	some e in verified_of(kind)
	not num(e.predicate, field)
	msg := sprintf("the '%s' evidence on this artifact is unusable: its predicate has no numeric '%s' field, so the gate cannot tell what it reports", [kind, field])
}

# ---------------------------------------------------------------------------
# Does the evidence actually say the artifact is good?
# ---------------------------------------------------------------------------

# A report with no tests is not evidence that anything was tested.
deny contains msg if {
	"unit-test" in required[input.stage]
	some e in verified_of("unit-test")
	num(e.predicate, "tests") == 0
	msg := "the 'unit-test' evidence reports 0 tests: that is not evidence that this artifact was tested"
}

deny contains msg if {
	"unit-test" in required[input.stage]
	some e in verified_of("unit-test")
	failed := num(e.predicate, "failed")
	failed > 0
	msg := sprintf("the 'unit-test' evidence reports %d failed test(s): this artifact did not pass its tests", [failed])
}

# Tests that all skipped would otherwise satisfy "tests > 0 and nothing failed".
deny contains msg if {
	"unit-test" in required[input.stage]
	some e in verified_of("unit-test")
	num(e.predicate, "tests") > 0
	num(e.predicate, "passed") == 0
	msg := sprintf("the 'unit-test' evidence reports %d test(s) but none passed: nothing was actually verified", [num(e.predicate, "tests")])
}

# No critical vulnerability may travel into the stage that requires a scan.
deny contains msg if {
	"security-scan" in required[input.stage]
	some e in verified_of("security-scan")
	critical := num(e.predicate, "critical")
	critical > 0
	msg := sprintf("the 'security-scan' evidence reports %d critical vulnerability(ies): %s promotion requires none", [critical, input.stage])
}

allow if count(deny) == 0
