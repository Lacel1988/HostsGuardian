"""Offline workspace and process exclusion regression tests."""
from dataclasses import asdict, replace
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from orchestrator.governance import workspace_binding, exclusive_managed_run, ManagedDevelopmentWorker
from orchestrator.decisions import ExecutionFailure, Status
from tests import test_governance as fixtures


class WorkspaceBindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.GovernanceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_candidate_and_retained_sources_are_not_active_instances(self):
        f = self.fixture
        (f.base / "historical.zip").write_bytes(b"retained")
        data = workspace_binding(f.profile)
        self.assertEqual(len(data["registered_worktrees"]), 2)
        self.assertFalse(data["authorization_transferred"])
        self.assertFalse(data["dispatch"])
        with exclusive_managed_run(f.profile):
            pass
        with exclusive_managed_run(f.profile):
            pass

    def test_missing_root_and_wrong_head(self):
        f = self.fixture
        for profile in (replace(f.profile, root=str(f.base / "missing")),
                        replace(f.profile, baseline="0" * 40)):
            with self.assertRaises((ValueError, FileNotFoundError)):
                workspace_binding(profile)

    def test_duplicate_registration_is_rejected(self):
        f = self.fixture
        original = subprocess.check_output
        def output(argv, **kwargs):
            if tuple(argv[-3:]) == ("worktree", "list", "--porcelain"):
                return ("worktree " + str(f.root) + "\n\nworktree " + str(f.root)).encode()
            return original(argv, **kwargs)
        with patch("orchestrator.governance.subprocess.check_output", side_effect=output):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                workspace_binding(f.profile)

    def test_migrated_profile_cannot_reuse_authorization(self):
        f = self.fixture
        authorization = f.auth()
        moved = replace(f.profile, id="new-reviewed-profile")
        result = ManagedDevelopmentWorker("fixture", moved, authorization).evaluate(f.operation)
        self.assertEqual(result.status, Status.BLOCK)
        self.assertEqual(result.reason_code, "STALE_AUTHORIZATION")

    def test_concurrent_process_is_blocked_then_release_allows_run(self):
        f = self.fixture
        payload = json.dumps(asdict(f.profile))
        script = """import json,sys
from orchestrator.governance import Profile, exclusive_managed_run
from orchestrator.decisions import ExecutionFailure
v=json.loads(sys.argv[1])
v['components']=dict(v['components'])
v['requirements']=dict(v['requirements'])
try:
    with exclusive_managed_run(Profile.load(v)):
        pass
except ExecutionFailure:
    sys.exit(7)
"""
        def child():
            return subprocess.run([sys.executable, "-B", "-c", script, payload],
                                  timeout=30, capture_output=True)
        with exclusive_managed_run(f.profile):
            result = child()
            self.assertEqual(result.returncode, 7, result.stderr.decode())
        result = child()
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_path_migration_invalidates_original_permission(self):
        f = self.fixture
        authorization = f.auth()
        destination = f.base / "relocated"
        f.git("worktree", "move", str(f.root), str(destination), cwd=f.repo)
        profile = replace(f.profile, root=str(destination))
        operation = replace(f.operation, cwd=str(destination))
        self.assertFalse(workspace_binding(profile)["authorization_transferred"])
        result = ManagedDevelopmentWorker("fixture", profile, authorization).evaluate(operation)
        self.assertEqual(result.reason_code, "STALE_AUTHORIZATION")

    def test_cli_lock_blocks_before_dispatch(self):
        import contextlib
        import io
        from orchestrator import managed
        f = self.fixture
        profile = asdict(f.profile)
        profile["components"] = dict(profile["components"])
        profile["requirements"] = dict(profile["requirements"])
        values = {"profile": profile, "request": asdict(f.operation),
                  "authorization": asdict(f.auth()), "budget": {"total_timeout_seconds": 30}}
        argv = []
        for name, value in values.items():
            path = f.base / (name + ".json")
            path.write_text(json.dumps(value))
            argv.extend(["--" + name, str(path)])
        argv.extend(["--artifacts", str(f.base / "lock-test-evidence")])
        with exclusive_managed_run(f.profile):
            with patch.object(managed, "run_operation") as dispatch:
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(managed.main(argv), 1)
                self.assertIn("ACTIVE_EXECUTION", output.getvalue())
                dispatch.assert_not_called()
