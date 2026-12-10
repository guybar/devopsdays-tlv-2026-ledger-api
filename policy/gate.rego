package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# verified evidence of one kind
ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# (1) no verified build-identity (both stages)
deny contains "no verified build-identity evidence" if count(ev("build-identity")) == 0

# (2) signature not verified (both stages)
deny contains "build-identity signature was not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# (3) evidence belongs to different content (both stages)
deny contains msg if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
	msg := sprintf("build-identity is for tree %v, expected %v", [e.predicate.tree, input.expected_tree])
}

# (4) unit tests: missing or failed (both stages)
deny contains "no verified unit-test evidence" if count(ev("unit-test")) == 0

deny contains msg if {
	some e in ev("unit-test")
	e.predicate.failed > 0
	msg := sprintf("unit tests failed: %v", [e.predicate.failed])
}

# (5) security scan: STAGING only. High findings do not block (learner's decision).
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains msg if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
	msg := sprintf("security scan found %v critical finding(s)", [e.predicate.critical])
}
