import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from harness.attestation import diff, inventory
from harness.trusted_apply import ProposalError, apply_proposals, validate_proposals

TEMP = Path(__file__).resolve().parents[1] / "_temp"
TEMP.mkdir(exist_ok=True)


class TrustedApplyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=TEMP)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "a.py").write_text("a = 1\n", encoding="utf-8")
        (self.root / "b.py").write_text("b = 1\n", encoding="utf-8")
        self.before = inventory(self.root)
        self.allowed = ["a.py", "b.py"]

    def proposal(self, path="a.py", content="a = 2\n"):
        entry = next(x for x in self.before["files"] if x["path"] == path)
        return {"path": path, "expected_before_sha256": entry["sha256"], "content": content}

    def validate(self, items, **limits):
        return validate_proposals(items, self.allowed, self.root, self.before,
                                  max_file_bytes=limits.get("file", 100),
                                  max_total_bytes=limits.get("total", 200))

    def test_valid_one_file(self):
        validated, evidence = self.validate([self.proposal()])
        self.assertEqual(evidence[0]["decision"], "accepted")
        self.assertEqual(apply_proposals(validated, self.root, self.before)["status"], "applied")
        self.assertEqual((self.root / "a.py").read_text(), "a = 2\n")

    def test_valid_two_files(self):
        validated, _ = self.validate([self.proposal(), self.proposal("b.py", "b = 2\n")])
        self.assertEqual(apply_proposals(validated, self.root, self.before)["status"], "applied")
        self.assertEqual((self.root / "b.py").read_text(), "b = 2\n")

    def test_unlisted_target(self):
        item = self.proposal()
        item["path"] = "other.py"
        with self.assertRaises(ProposalError): self.validate([item])

    def test_path_traversal(self):
        self.allowed.append("../a.py")
        item = self.proposal()
        item["path"] = "../a.py"
        with self.assertRaises(ProposalError): self.validate([item])

    def test_absolute_path(self):
        item = self.proposal()
        item["path"] = str(self.root / "a.py")
        self.allowed.append(item["path"])
        with self.assertRaises(ProposalError): self.validate([item])

    def test_unc_path(self):
        item = self.proposal()
        item["path"] = r"\\server\share\a.py"
        self.allowed.append(item["path"])
        with self.assertRaises(ProposalError): self.validate([item])

    def test_alternate_drive(self):
        item = self.proposal()
        item["path"] = r"E:\a.py"
        self.allowed.append(item["path"])
        with self.assertRaises(ProposalError): self.validate([item])

    def test_case_insensitive_duplicate(self):
        other = self.proposal()
        other["path"] = "A.py"
        self.allowed.append("A.py")
        with self.assertRaisesRegex(ProposalError, "duplicate"): self.validate([self.proposal(), other])

    def test_duplicate_target(self):
        with self.assertRaisesRegex(ProposalError, "duplicate"): self.validate([self.proposal(), self.proposal()])

    def test_wrong_expected_hash(self):
        item = self.proposal()
        item["expected_before_sha256"] = "0" * 64
        with self.assertRaises(ProposalError): self.validate([item])

    def test_source_drift_before_apply(self):
        validated, _ = self.validate([self.proposal()])
        (self.root / "a.py").write_text("drift\n")
        report = apply_proposals(validated, self.root, self.before)
        self.assertEqual(report["status"], "failed")
        self.assertEqual((self.root / "a.py").read_text(), "drift\n")

    def test_attempted_creation(self):
        (self.root / "new.py").write_text("new\n")
        item = {"path": "new.py", "expected_before_sha256": hashlib.sha256(b"new\n").hexdigest(), "content": "newer\n"}
        self.allowed.append("new.py")
        with self.assertRaisesRegex(ProposalError, "absent"): self.validate([item])

    def test_deletion_and_rename_fields_rejected(self):
        for field in ("delete", "rename_to"):
            with self.subTest(field=field):
                item = self.proposal()
                item[field] = True
                with self.assertRaises(ProposalError): self.validate([item])

    def test_directory_target(self):
        (self.root / "dir").mkdir()
        item = self.proposal()
        item["path"] = "dir"
        self.allowed.append("dir")
        with self.assertRaises(ProposalError): self.validate([item])

    def test_nul_content(self):
        item = self.proposal(content="a\x00b")
        with self.assertRaisesRegex(ProposalError, "binary"): self.validate([item])

    def test_noop_metadata_only_replacement_rejected(self):
        with self.assertRaisesRegex(ProposalError, "no-op"):
            self.validate([self.proposal(content=(self.root / "a.py").read_bytes().decode("utf-8"))])

    def test_other_control_content(self):
        with self.assertRaisesRegex(ProposalError, "binary"): self.validate([self.proposal(content="a\x01b")])

    def test_malformed_set_and_element(self):
        for value in (None, {}, [None], [{"path": "a.py"}]):
            with self.subTest(value=value):
                with self.assertRaises(ProposalError): self.validate(value)

    def test_invalid_sha_shape(self):
        for value in ("a" * 63, "A" * 64, "z" * 64, None):
            with self.subTest(value=value):
                item = self.proposal()
                item["expected_before_sha256"] = value
                with self.assertRaises(ProposalError): self.validate([item])

    def test_oversize_file(self):
        with self.assertRaisesRegex(ProposalError, "size limit"): self.validate([self.proposal(content="a" * 11)], file=10)

    def test_oversize_total(self):
        with self.assertRaisesRegex(ProposalError, "size limit"):
            self.validate([self.proposal(content="a" * 8), self.proposal("b.py", "b" * 8)], file=10, total=15)

    def test_surrogate_rejected(self):
        with self.assertRaisesRegex(ProposalError, "UTF-8"): self.validate([self.proposal(content="\ud800")])

    def test_symlink_target_rejected_when_supported(self):
        (self.root / "a.py").unlink()
        try:
            os.symlink(self.root / "b.py", self.root / "a.py")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(ProposalError): self.validate([self.proposal()])

    def test_all_validated_before_first_write(self):
        bad = self.proposal("b.py", "b = 2\n")
        bad["expected_before_sha256"] = "0" * 64
        with self.assertRaises(ProposalError): self.validate([self.proposal(), bad])
        self.assertEqual((self.root / "a.py").read_text(), "a = 1\n")

    def test_second_file_failure_rolls_back(self):
        validated, _ = self.validate([self.proposal(), self.proposal("b.py", "b = 2\n")])
        from harness.trusted_apply import _replace
        calls = 0
        def fail_second(target, raw, mode):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("injected second-file failure")
            return _replace(target, raw, mode)
        with patch("harness.trusted_apply._replace", side_effect=fail_second):
            report = apply_proposals(validated, self.root, self.before)
        self.assertEqual(report["rollback"]["status"], "restored")
        self.assertEqual(diff(self.before, inventory(self.root)), [])

    def test_rollback_failure_is_explicit(self):
        validated, _ = self.validate([self.proposal(), self.proposal("b.py", "b = 2\n")])
        from harness.trusted_apply import _replace
        calls = 0
        def fail_after_first(target, raw, mode):
            nonlocal calls
            calls += 1
            if calls >= 2:
                raise OSError("injected failure")
            return _replace(target, raw, mode)
        with patch("harness.trusted_apply._replace", side_effect=fail_after_first):
            report = apply_proposals(validated, self.root, self.before)
        self.assertEqual(report["rollback"]["status"], "incomplete")
        self.assertEqual(report["status"], "failed")

    def test_empty_directory_detected(self):
        (self.root / "unexpected").mkdir()
        self.assertIn(("CREATED", "unexpected"), {(x["kind"], x["path"]) for x in diff(self.before, inventory(self.root))})


if __name__ == "__main__":
    unittest.main()
