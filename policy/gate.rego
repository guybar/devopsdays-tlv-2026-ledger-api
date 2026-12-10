package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# verified evidence of one kind
ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# Rule 1: verified build-identity evidence must exist (both stages)
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# Rule 2: build-identity signature must be verified (both stages)
deny contains "build-identity signature was not verified" if {
	some e in ev("build-identity")
	not e.predicate.signatureVerified == true
}

# Rule 3: build-identity must belong to the expected content (both stages)
deny contains "build-identity belongs to different content than expected_tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# Rule 4: verified unit-test evidence with no failures (both stages)
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains "unit tests failed" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# Rule 5: STAGING only: verified security-scan with no critical findings
# (high findings do not block STAGING - decision of the learner)
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security scan reports critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# Rule 6: PROD only: a verified release-approval by the required role
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains "no release-approval by the required role (Release Manager)" if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
}
