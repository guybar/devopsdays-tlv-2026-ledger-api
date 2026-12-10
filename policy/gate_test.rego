package lab.gate_test

import rego.v1

import data.lab.gate

bi(tree, sig) := {"kind": "build-identity", "verified": true, "signer": "s", "predicate": {"signatureVerified": sig, "tree": tree}}

ut(failed) := {"kind": "unit-test", "verified": true, "signer": "s", "predicate": {"failed": failed}}

ss(crit, high) := {"kind": "security-scan", "verified": true, "signer": "s", "predicate": {"critical": crit, "high": high}}

good := [bi("T", true), ut(0)]

mk(stage, evid) := {"stage": stage, "expected_tree": "T", "evidence": evid}

# baseline
test_dev_allow if gate.allow with input as mk("DEV", good)
test_staging_allow if gate.allow with input as mk("STAGING", array.concat(good, [ss(0, 0)]))

# rule 1
test_r1_allow if not "no verified build-identity evidence" in gate.deny with input as mk("DEV", good)
test_r1_deny_missing if "no verified build-identity evidence" in gate.deny with input as mk("DEV", [ut(0)])
test_r1_deny_unverified_record if "no verified build-identity evidence" in gate.deny with input as mk("DEV", [object.union(bi("T", true), {"verified": false}), ut(0)])

# rule 2
test_r2_allow if not "build-identity signature was not verified" in gate.deny with input as mk("DEV", good)
test_r2_deny if "build-identity signature was not verified" in gate.deny with input as mk("DEV", [bi("T", false), ut(0)])

# rule 3
test_r3_allow if not "build-identity belongs to different content than expected_tree" in gate.deny with input as mk("DEV", good)
test_r3_deny if "build-identity belongs to different content than expected_tree" in gate.deny with input as mk("DEV", [bi("OTHER", true), ut(0)])

# rule 4
test_r4_allow if not "unit tests failed" in gate.deny with input as mk("DEV", good)
test_r4_deny_missing if "no verified unit-test evidence" in gate.deny with input as mk("DEV", [bi("T", true)])
test_r4_deny_failed if "unit tests failed" in gate.deny with input as mk("DEV", [bi("T", true), ut(2)])

# rule 5 (STAGING only)
test_r5_allow if not "no verified security-scan evidence" in gate.deny with input as mk("STAGING", array.concat(good, [ss(0, 0)]))
test_r5_deny_missing if "no verified security-scan evidence" in gate.deny with input as mk("STAGING", good)
test_r5_deny_critical if "security scan reports critical findings" in gate.deny with input as mk("STAGING", array.concat(good, [ss(1, 0)]))
test_r5_dev_not_required if gate.allow with input as mk("DEV", good)
test_r5_high_does_not_block if gate.allow with input as mk("STAGING", array.concat(good, [ss(0, 5)]))
test_missing_all_denies if not gate.allow with input as mk("DEV", [])

# rule 6 (PROD only)
ra(role) := {"kind": "release-approval", "verified": true, "signer": "s", "predicate": {"approver": "x", "role": role, "ticket": "CHG1"}}

test_r6_allow if gate.allow with input as mk("PROD", array.concat(good, [ra("Release Manager")]))
test_r6_deny_missing if "no verified release-approval evidence" in gate.deny with input as mk("PROD", good)
test_r6_deny_wrong_role if "no release-approval by the required role (Release Manager)" in gate.deny with input as mk("PROD", array.concat(good, [ra("Developer")]))
test_r6_wrong_role_denies if not gate.allow with input as mk("PROD", array.concat(good, [ra("Developer")]))
test_r6_wrong_then_correct_allows if gate.allow with input as mk("PROD", array.concat(good, [ra("Developer"), ra("Release Manager")]))
test_r6_unverified_approval_denies if not gate.allow with input as mk("PROD", array.concat(good, [object.union(ra("Release Manager"), {"verified": false})]))
test_r6_dev_not_required if gate.allow with input as mk("DEV", good)
test_r6_staging_not_required if gate.allow with input as mk("STAGING", array.concat(good, [ss(0, 0)]))
