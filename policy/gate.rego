package lab.gate

import rego.v1

# Promotion gate. Input: {stage, expected_tree, evidence:[{kind, verified, signer, predicate}]}
# Fail closed: anything that is not explicitly allowed is denied; missing evidence denies.

default allow := false

allow if count(deny) == 0

# Only verified evidence counts.
ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# (1) no verified build-identity (DEV and STAGING)
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# (2) commit signature not verified
deny contains "build identity: commit signature was not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# (3) build identity belongs to different content
deny contains msg if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
	msg := sprintf("build identity is for tree %v, expected %v", [e.predicate.tree, input.expected_tree])
}

# (4) no verified unit-test evidence, or failed tests
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains msg if {
	some e in ev("unit-test")
	e.predicate.failed > 0
	msg := sprintf("unit tests failed: %v", [e.predicate.failed])
}

# (5) STAGING only: no verified security-scan, or critical findings (high findings do not block)
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains msg if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
	msg := sprintf("security scan reports %v critical finding(s)", [e.predicate.critical])
}
