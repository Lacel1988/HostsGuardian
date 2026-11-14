"""Isolated G4/R3 preimage, quarantine and restore cases; no live Reviewer."""
import json
import unittest
from unittest.mock import patch
from orchestrator import recovery
from orchestrator.governance import exclusive_managed_run
from orchestrator.ledger import canonical, evidence_hash
from dataclasses import asdict
from tests import test_governance as fixtures


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.GovernanceTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.run = self.f.base / "evidence"
        self.run.mkdir()
        self.f.edits(["Core/a.txt", "Wpf/b.txt"])
        event = {"sequence": 1, "previous_hash": "0"*64, "task_id": "task-1",
                 "run_binding": {"workspace": {"root": str(self.f.root)},
                                 "operation": asdict(self.f.operation)}}
        event["event_hash"] = evidence_hash(event)
        self.original_ledger = canonical(event) + "\n"
        (self.run / "events.jsonl").write_text(self.original_ledger, encoding="utf-8")

        with exclusive_managed_run(self.f.profile):
            recovery.begin(self.f.root, self.f.operation, self.f.profile, "task-1", self.run)

    def edit(self, name="Core/a.txt"):
        (self.f.root / name).write_text("authorized replacement")

    def approve(self):
        value = recovery.inspect(self.f.root)
        value.update(id="recovery-1", operator_ref="explicit-fixture-operator")
        return value, recovery.sha(canonical(value).encode())

    def restore(self):
        approval, anchor = self.approve()
        return recovery.restore(approval, anchor)

    def test_successful_completion_releases_quarantine(self):
        self.edit()
        self.edit("Wpf/b.txt")
        outcome = recovery.finish(self.f.root, success=True)
        self.assertTrue(outcome["changed"])
        recovery.check_clear(self.f.root)

    def test_failure_before_writes_releases_only_unchanged_tree(self):
        recovery.finish(self.f.root)
        recovery.check_clear(self.f.root)

    def test_partial_write_preserves_and_restores(self):
        self.edit()
        recovery.finish(self.f.root)
        with self.assertRaisesRegex(ValueError, "QUARANTINED"):
            recovery.check_clear(self.f.root)
        self.assertEqual(self.restore()["status"], "PASS")
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "user original")
        self.assertEqual((self.f.root / "Wpf/b.txt").read_text(), "user original")
        self.assertEqual((self.run / "events.jsonl").read_text(), self.original_ledger)

    def test_crash_without_postimage_can_restore_known_partial_state(self):
        self.edit()
        self.assertFalse((self.run / "postimage.json").exists())
        self.assertEqual(self.restore()["status"], "PASS")

    def test_reviewer_fail_and_inconclusive_remain_quarantined(self):
        for verdict in ("FAIL", "INCONCLUSIVE"):
            with self.subTest(verdict=verdict):
                self.edit()
                recovery.finish(self.f.root)
                self.assertTrue(recovery.marker_path(self.f.root).exists())
                self.assertFalse(json.loads((self.run / "postimage.json").read_text())["technical_completion"])

    def test_corrupt_and_missing_preimage_block(self):
        path = self.run / "preimage.json"
        raw = path.read_bytes()
        path.write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.restore()
        path.unlink()
        with self.assertRaises(OSError):
            self.restore()
        path.write_bytes(raw)

    def test_target_drift_and_foreign_changes_block(self):
        self.edit()
        approval, anchor = self.approve()
        (self.f.root / "Core/a.txt").write_text("later user work")
        with self.assertRaises(ValueError):
            recovery.restore(approval, anchor)
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "later user work")

    def test_unrelated_untracked_file_is_preserved(self):
        self.edit()
        user = self.f.root / "user-new.txt"
        user.write_text("valuable")
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual(user.read_text(), "valuable")

    def test_invalid_authorization_and_repeated_restore(self):
        self.edit()
        approval, anchor = self.approve()
        with self.assertRaises(ValueError):
            recovery.restore(approval, "0"*64)
        self.assertEqual(recovery.restore(approval, anchor)["status"], "PASS")
        with self.assertRaises(OSError):
            recovery.restore(approval, anchor)

    def test_restore_failure_retains_quarantine_and_consumes_attempt(self):
        self.edit()
        original = recovery.durable
        def fail_target(path, raw):
            if str(path).endswith("a.txt"):
                raise OSError("fixture write failure")
            return original(path, raw)
        with patch.object(recovery, "durable", side_effect=fail_target):
            with self.assertRaises(OSError):
                self.restore()
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "authorized replacement")
        with self.assertRaises(ValueError):
            self.restore()

    def test_index_or_ledger_drift_blocks(self):
        self.edit()
        recovery.finish(self.f.root)
        (self.run / "events.jsonl").write_text("tampered")
        with self.assertRaises(ValueError):
            self.restore()

    def test_parallel_recovery_blocked(self):
        from orchestrator.decisions import ExecutionFailure
        self.edit()
        with exclusive_managed_run(self.f.profile):
            with self.assertRaises(ExecutionFailure):
                self.restore()
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "authorized replacement")

    def test_hardlink_target_rejected_without_user_loss(self):
        import os
        self.edit()
        path = self.f.root / "Core/a.txt"
        os.link(path, self.f.base / "outside.txt")
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual((self.f.base / "outside.txt").read_text(), "authorized replacement")

    def test_index_drift_blocks_without_reset(self):
        self.edit()
        self.f.git("add", "Core/a.txt")
        staged = recovery.index_bytes(self.f.root)
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual(recovery.index_bytes(self.f.root), staged)

    def test_independent_tree_not_quarantined(self):
        recovery.check_clear(self.f.repo)

    def test_preexisting_untracked_target_restored(self):
        recovery.finish(self.f.root)
        path = self.f.root / "Core/user.txt"
        path.write_bytes(b"valuable\x00bytes")
        self.f.operation = self.f.edits(["Core/user.txt"])
        run = self.f.base / "untracked-evidence"
        run.mkdir()
        recovery.begin(self.f.root, self.f.operation, self.f.profile, "task-2", run)
        path.write_text("authorized replacement")
        self.assertEqual(self.restore()["status"], "PASS")
        self.assertEqual(path.read_bytes(), b"valuable\x00bytes")

    def test_created_untracked_target_removed_only_by_authorized_restore(self):
        recovery.finish(self.f.root)
        self.f.operation = self.f.edits(["Core/new.txt"])
        run = self.f.base / "new-evidence"
        run.mkdir()
        recovery.begin(self.f.root, self.f.operation, self.f.profile, "task-2", run)
        path = self.f.root / "Core/new.txt"
        path.write_text("authorized replacement")
        self.assertEqual(self.restore()["status"], "PASS")
        self.assertFalse(path.exists())

    def test_normal_cli_g5_failure_persists_and_rejects_second_dispatch(self):
        import contextlib
        from dataclasses import asdict
        import io
        from orchestrator import managed
        recovery.finish(self.f.root)
        profile = asdict(self.f.profile)
        profile["components"] = dict(profile["components"])
        profile["requirements"] = dict(profile["requirements"])
        values = {"profile": profile, "request": asdict(self.f.operation),
                  "authorization": asdict(self.f.auth(("core", "wpf"))),
                  "budget": {"total_timeout_seconds": 60}}
        argv = []
        for name, value in values.items():
            path = self.f.base / (name + ".json")
            path.write_text(json.dumps(value))
            argv.extend(["--" + name, str(path)])
        argv.extend(["--artifacts", str(self.f.base / "managed-run")])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(managed.main(argv), 1)
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "authorized replacement")
        # Fresh source authorization cannot bypass the existing quarantine.
        (self.f.base / "authorization.json").write_text(json.dumps(asdict(self.f.auth(("core", "wpf")))))
        with patch.object(managed, "run_operation") as dispatch:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(managed.main(argv), 1)
            dispatch.assert_not_called()

    def test_expired_g3_keeps_durable_marker(self):
        from orchestrator.budget import ExecutionBudget
        from orchestrator.decisions import ExecutionFailure
        self.edit()
        clock = [0.0]
        budget = ExecutionBudget(1, clock=lambda: clock[0])
        with budget.activate():
            clock[0] = 2.0
            with self.assertRaises(ExecutionFailure):
                recovery.finish(self.f.root)
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertEqual(self.restore()["status"], "PASS")

    def test_backup_write_failure_prevents_marker_and_source_changes(self):
        recovery.finish(self.f.root)
        new_run = self.f.base / "failed-preimage"
        new_run.mkdir()
        with patch.object(recovery, "durable", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                recovery.begin(self.f.root, self.f.operation, self.f.profile, "failed", new_run)
        recovery.check_clear(self.f.root)
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "user original")

    def test_partial_recovery_failure_can_resume_with_fresh_approval(self):
        self.edit()
        self.edit("Wpf/b.txt")
        original = recovery.durable
        def fail_second(path, raw):
            if str(path).endswith("b.txt"):
                raise OSError("second restore write failed")
            return original(path, raw)
        with patch.object(recovery, "durable", side_effect=fail_second):
            with self.assertRaises(OSError):
                self.restore()
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "user original")
        self.assertEqual((self.f.root / "Wpf/b.txt").read_text(), "authorized replacement")
        approval, _ = self.approve()
        approval["id"] = "separately-authorized-retry"
        anchor = recovery.sha(canonical(approval).encode())
        self.assertEqual(recovery.restore(approval, anchor)["status"], "PASS")

    def test_evidence_link_rejected(self):
        self.edit()
        path_type = type(self.run / "preimage.json")
        original = path_type.is_symlink
        def linked(path):
            return path.name == "preimage.json" or original(path)
        with patch.object(path_type, "is_symlink", linked):
            with self.assertRaises(ValueError):
                self.restore()

    def test_drift_during_backup_prevents_dispatch_marker(self):
        recovery.finish(self.f.root)
        run = self.f.base / "drift-preimage"
        run.mkdir()
        original = recovery.durable
        def drift(path, raw):
            original(path, raw)
            if path.name == "preimage.json":
                (self.f.root / "user.txt").write_text("concurrent work")
        with patch.object(recovery, "durable", side_effect=drift):
            with self.assertRaises(ValueError):
                recovery.begin(self.f.root, self.f.operation, self.f.profile, "drift", run)
        recovery.check_clear(self.f.root)
        self.assertEqual((self.f.root / "user.txt").read_text(), "concurrent work")

    def test_crash_ledger_chain_or_binding_corruption_blocks(self):
        self.edit()
        path = self.run / "events.jsonl"
        event = json.loads(self.original_ledger)
        event["task_id"] = "foreign-task"
        event["event_hash"] = evidence_hash({k:v for k,v in event.items() if k != "event_hash"})
        path.write_text(canonical(event) + "\n")
        with self.assertRaisesRegex(ValueError, "task/root/operation"):
            self.restore()
        path.write_text(self.original_ledger[:-1])
        with self.assertRaises(ValueError):
            self.restore()

    def test_real_executor_second_write_failure_is_recoverable(self):
        import contextlib
        import io
        from orchestrator import managed
        recovery.finish(self.f.root)
        profile = asdict(self.f.profile)
        profile["components"] = dict(profile["components"])
        profile["requirements"] = dict(profile["requirements"])
        values = {"profile": profile, "request": asdict(self.f.operation),
                  "authorization": asdict(self.f.auth(("core", "wpf"))),
                  "budget": {"total_timeout_seconds": 60}}
        argv = []
        for name, value in values.items():
            path = self.f.base / (name + ".json")
            path.write_text(json.dumps(value))
            argv.extend(["--" + name, str(path)])
        argv.extend(["--artifacts", str(self.f.base / "write-failure-run")])
        target = self.f.root / "Wpf/b.txt"
        path_type = type(target)
        original = path_type.write_bytes
        def fail_second(path, raw):
            if path == target:
                raise OSError("isolated second source write failure")
            return original(path, raw)
        with patch.object(path_type, "write_bytes", fail_second):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(managed.main(argv), 1)
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertEqual((self.f.root / "Core/a.txt").read_text(), "authorized replacement")
        self.assertEqual(target.read_text(), "user original")
        self.assertEqual(self.restore()["status"], "PASS")

    def test_late_drift_cannot_clear_quarantine_as_success(self):
        self.edit()
        self.edit("Wpf/b.txt")
        (self.f.root / "user.txt").write_text("external concurrent change")
        with self.assertRaisesRegex(ValueError, "Post-completion"):
            recovery.finish(self.f.root, success=True)
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertFalse(json.loads((self.run / "postimage.json").read_text())["technical_completion"])

    def test_ignored_target_is_not_mistaken_for_unchanged_tree(self):
        recovery.finish(self.f.root)
        (self.f.root / ".gitignore").write_text("Core/ignored.txt\n")
        path = self.f.root / "Core/ignored.txt"
        path.write_text("original ignored user data")
        self.f.operation = self.f.edits(["Core/ignored.txt"])
        run = self.f.base / "ignored-evidence"
        run.mkdir()
        recovery.begin(self.f.root, self.f.operation, self.f.profile, "ignored-task", run)
        path.write_text("authorized replacement")
        self.assertTrue(recovery.finish(self.f.root)["changed"])
        self.assertTrue(recovery.marker_path(self.f.root).exists())
        self.assertEqual(self.restore()["status"], "PASS")
        self.assertEqual(path.read_text(), "original ignored user data")
