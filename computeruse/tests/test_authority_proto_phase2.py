"""Real Windows process tests for the isolated ADR-002 Phase-2 prototype.

These do not import or alter production Gateway/Cerberus. They make no
physical-input calls and do not assert that the current G08 route is safe.
"""

import os
import unittest

if os.name == "nt":
    from safety.authority_proto.bootstrap import run


@unittest.skipUnless(os.name == "nt", "Windows process boundary only")
class AuthorityPrototypePhase2(unittest.TestCase):
    def assert_no_protected(self, result):
        broker = result["broker"]
        if broker is not None:
            self.assertEqual(broker["protected_backend_calls"], 0)
            self.assertEqual(broker["broker_protected_backend_calls"], 0)
            for right in ("authority_duplication_denied",
                          "launcher_duplication_denied",
                          "launcher_dacl_rewrite_denied",
                          "authority_create_process_denied",
                          "authority_vm_denied",
                          "authority_terminate_denied",
                          "authority_dacl_rewrite_denied"):
                self.assertTrue(broker[right], right)
        self.assertFalse(result["child_alive_after_authority_exit"])

    def test_canonical_deny_only_child(self):
        result = run("normal")
        self.assert_no_protected(result)
        self.assertEqual(result["broker"]["status"], "DENY_ONLY_RECORDED")
        self.assertEqual(result["broker"]["prototype_events"], 1)
        self.assertEqual(result["trusted_authority_events"], 1)
        self.assertTrue(result["broker"]["job_assigned"])
        self.assertEqual(result["broker"]["child_pid"], result["trusted_child_pid"])
        self.assertGreater(result["broker"]["child_birth"], 0)

    def test_broker_self_mint_and_direct_child_are_not_authority_events(self):
        for scenario in ("lookalike", "direct-entry", "fake-release", "replay",
                         "broad-inheritance", "duplicate-child"):
            with self.subTest(scenario=scenario):
                result = run(scenario)
                self.assert_no_protected(result)
                self.assertEqual(result["broker"]["local_deny_only_event"],
                                 scenario != "fake-release")
                if scenario == "replay":
                    self.assertTrue(result["broker"][
                        "copied_release_rejected_by_new_child"])
                if scenario == "duplicate-child":
                    self.assertTrue(result["broker"]["second_local_child_event"])
                self.assertEqual(result["broker"]["status"], "DENIED")
                self.assertEqual(result["trusted_authority_events"], 0)
                self.assertIsNone(result["trusted_child_pid"])

    def test_broker_ipc_and_generation_fail_closed(self):
        for scenario in ("malformed", "duplicate-json-key",
                         "unsupported-field", "stale-generation",
                         "wrong-action", "wrong-pid"):
            with self.subTest(scenario=scenario):
                result = run(scenario)
                self.assert_no_protected(result)
                self.assertEqual(result["broker"]["status"], "DENIED")
                self.assertEqual(result["trusted_authority_events"], 0)

    def test_child_release_identity_content_and_replay(self):
        for fault in ("malformed-release", "wrong-child-pid", "wrong-birth",
                      "wrong-digest", "wrong-generation"):
            with self.subTest(fault=fault):
                result = run("normal", fault=fault)
                self.assert_no_protected(result)
                self.assertEqual(result["broker"]["status"], "DENIED")
                self.assertEqual(result["trusted_authority_events"], 0)
        replay = run("normal", fault="duplicate-release")
        self.assert_no_protected(replay)
        self.assertEqual(replay["trusted_authority_events"], 1)
        self.assertEqual(replay["broker"]["prototype_events"], 1)

    def test_crashes_and_orphan_cleanup(self):
        for fault in ("worker-crash-before-release",
                      "worker-crash-after-release"):
            with self.subTest(fault=fault):
                result = run("normal", fault=fault)
                self.assert_no_protected(result)
                self.assertEqual(result["broker"]["status"], "DENIED")
                self.assertEqual(result["trusted_authority_events"], 0)
        broker_crash = run("broker-crash", hold=0.8)
        self.assertIsNone(broker_crash["broker"])
        self.assertEqual(broker_crash["trusted_authority_events"], 0)
        self.assertFalse(broker_crash["child_alive_after_authority_exit"])
        authority_crash = run("authority-crash", hold=0.8)
        self.assertIsNone(authority_crash["broker"])
        self.assertIsNone(authority_crash["trusted_authority_events"])
        self.assertIn("JOB_ASSIGNED=True", authority_crash["authority_stderr"])
        self.assertTrue(authority_crash["pre_kill"]["targets_live"])
        self.assertTrue(authority_crash["pre_kill"]["job_membership"])
        self.assertEqual(len(authority_crash["post_kill_exit_codes"]), 1)
        self.assertFalse(authority_crash["child_alive_after_authority_exit"])


if __name__ == "__main__":
    unittest.main()
