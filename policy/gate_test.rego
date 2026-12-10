package lab.gate_test

import rego.v1

import data.lab.gate

bi := {"kind": "build-identity", "verified": true, "signer": "s", "predicate": {"signatureVerified": true, "tree": "T"}}

ut := {"kind": "unit-test", "verified": true, "signer": "s", "predicate": {"failed": 0}}

ss := {"kind": "security-scan", "verified": true, "signer": "s", "predicate": {"critical": 0, "high": 3}}

mk(stage, evs) := {"stage": stage, "expected_tree": "T", "evidence": evs}

# rule 1
test_r1_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r1_deny_missing if {
	not gate.allow with input as mk("DEV", [ut])
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [ut])
}

# rule 2
test_r2_allow if gate.allow with input as mk("STAGING", [bi, ut, ss])

test_r2_deny if {
	bad := object.union(bi, {"predicate": {"signatureVerified": false, "tree": "T"}})
	not gate.allow with input as mk("DEV", [bad, ut])
	"build-identity signature was not verified" in gate.deny with input as mk("DEV", [bad, ut])
}

# rule 3
test_r3_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r3_deny if {
	other := object.union(bi, {"predicate": {"signatureVerified": true, "tree": "X"}})
	not gate.allow with input as mk("DEV", [other, ut])
}

# rule 4
test_r4_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r4_deny_missing if not gate.allow with input as mk("DEV", [bi])

test_r4_deny_failed if {
	bad := object.union(ut, {"predicate": {"failed": 2}})
	not gate.allow with input as mk("DEV", [bi, bad])
}

# rule 5
test_r5_allow_staging if gate.allow with input as mk("STAGING", [bi, ut, ss])

test_r5_deny_staging_missing if not gate.allow with input as mk("STAGING", [bi, ut])

test_r5_deny_staging_critical if {
	bad := object.union(ss, {"predicate": {"critical": 1, "high": 0}})
	not gate.allow with input as mk("STAGING", [bi, ut, bad])
}

test_r5_dev_needs_no_scan if gate.allow with input as mk("DEV", [bi, ut])

test_r5_high_does_not_block if gate.allow with input as mk("STAGING", [bi, ut, ss])

# unverified evidence never counts
test_unverified_ignored if {
	bad := object.union(bi, {"verified": false})
	not gate.allow with input as mk("DEV", [bad, ut])
}
