package lab.gate_test

import rego.v1

import data.lab.gate

bi(sig, tree) := {"kind": "build-identity", "verified": true, "signer": "k", "predicate": {"signatureVerified": sig, "tree": tree}}

ut(failed) := {"kind": "unit-test", "verified": true, "signer": "k", "predicate": {"failed": failed}}

ss(crit) := {"kind": "security-scan", "verified": true, "signer": "k", "predicate": {"critical": crit, "high": 3}}

good := [bi(true, "T1"), ut(0)]

mk(stage, evid) := {"stage": stage, "expected_tree": "T1", "evidence": evid}

# Rule 1: build-identity
test_r1_allow if gate.allow with input as mk("DEV", good)

test_r1_deny_missing if "no verified build-identity evidence" in gate.deny with input as mk("DEV", [ut(0)])

test_r1_deny_unverified if {
	e := object.union(bi(true, "T1"), {"verified": false})
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [e, ut(0)])
}

# Rule 2: signature
test_r2_allow if gate.allow with input as mk("STAGING", array.concat(good, [ss(0)]))

test_r2_deny if {
	not gate.allow with input as mk("DEV", [bi(false, "T1"), ut(0)])
	"build identity: commit signature was not verified" in gate.deny with input as mk("DEV", [bi(false, "T1"), ut(0)])
}

# Rule 3: tree
test_r3_allow if gate.allow with input as mk("DEV", [bi(true, "T1"), ut(0)])

test_r3_deny if {
	not gate.allow with input as mk("DEV", [bi(true, "OTHER"), ut(0)])
	count(gate.deny) == 1 with input as mk("DEV", [bi(true, "OTHER"), ut(0)])
}

# Rule 4: unit tests
test_r4_allow if gate.allow with input as mk("DEV", [bi(true, "T1"), ut(0)])

test_r4_deny_missing if "no verified unit-test evidence" in gate.deny with input as mk("DEV", [bi(true, "T1")])

test_r4_deny_failed if "unit tests failed: 2" in gate.deny with input as mk("DEV", [bi(true, "T1"), ut(2)])

# Rule 5: security scan (STAGING only)
test_r5_allow_high_ok if gate.allow with input as mk("STAGING", array.concat(good, [ss(0)]))

test_r5_deny_missing if "no verified security-scan evidence" in gate.deny with input as mk("STAGING", good)

test_r5_deny_critical if not gate.allow with input as mk("STAGING", array.concat(good, [ss(1)]))

test_r5_dev_ignores_scan if gate.allow with input as mk("DEV", good)

test_missing_everything_denied if not gate.allow with input as mk("DEV", [])
