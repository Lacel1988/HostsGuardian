"""Fixture checks for the task adapter, with mock native approval and G5."""
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from orchestrator.governance import digest
from orchestrator.workers import locked_windows_path
from tests.test_protected_edit_route import entry


class DevelopmentTaskTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        base = Path(sandbox.name).resolve()
        self.root, self.control, self.evidence = (base / part for part in ('source', 'control', 'sealed'))
        for path in (self.root, self.control, self.evidence):
            path.mkdir()
        self.cfg = {'allow_development': True, 'control': str(self.control), 'artifacts': str(self.evidence),
                    'development_initial_source_identity': '1' * 64, 'development_initial_index_identity': '4' * 64}
        steps = []
        for index, before in enumerate(('1' * 64, digest({'fixture': '2' * 64})), 1):
            step = {}
            for name in entry.STEP_INPUTS:
                path = self.control / f'{name}-{index}.json'
                data = {'source_identity': before} if name == 'authorization' else {'fixture': name}
                path.write_text(json.dumps(data), encoding='utf-8')
                step[name] = {'name': path.name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
            steps.append(step)
        self.plan = {'schema': 'hg-development-task-v1', 'id': 'fixture-task', 'root': str(self.root),
                     'goal': 'Review a bounded worktree change', 'initial_source_identity': '1' * 64,
                     'expires_utc': int(time.time()) + 120, 'policy_identity': digest(self.cfg), 'steps': steps}
        self.path = self.control / 'task.json'
        self.status = self.evidence / 'task-fixture-task.status'
        self.identity = '1' * 64
        self.calls = []
        self.credential = object()
        self.enterContext(patch('orchestrator.workers.locked_windows_path', side_effect=lambda *a, **k: nullcontext()))
        self.enterContext(patch('orchestrator.windows_operator.operator_owned'))
        self.enterContext(patch('orchestrator.windows_operator.require_operator'))
        self.enterContext(patch('orchestrator.windows_operator.write_sealed_file',
                                side_effect=lambda path, raw: path.write_bytes(raw)))
        self.prompt = self.enterContext(patch('orchestrator.windows_operator.Credential',
                                              return_value=nullcontext(self.credential)))
        self.enterContext(patch('orchestrator.governance.source_identity', side_effect=lambda _: self.identity))
        self.index = self.enterContext(patch.object(entry, 'current_index_identity', return_value='4' * 64))
        self.enterContext(patch.object(entry, 'managed_payload'))
        self.invoke_managed = entry.invoke_managed
        self.enterContext(patch.object(entry, 'invoke_managed', side_effect=self.dispatch))
        self.enterContext(patch('orchestrator.ledger.Ledger.verify_managed',
                                return_value={'status': 'PASS', 'task_id': 'synthetic-step'}))

    def dispatch(self, argv, cfg, root, *, task_credential, deadline, checkpoint_step):
        self.assertIs(task_credential, self.credential)
        self.assertGreater(deadline, time.monotonic())
        path = Path(argv[argv.index('--artifacts') + 1])
        path.mkdir()
        self.calls.append(path)
        observed = {'fixture': str(len(self.calls) + 1) * 64}
        self.identity = digest(observed)
        (path / 'completion.json').write_bytes(b'fixture only')
        (path / 'summary.json').write_text(json.dumps({'revalidation': {'source_identity': self.identity}}))
        checkpoint_step(path, {'source': observed})
        return 0

    def run_plan(self):
        self.path.write_text(json.dumps(self.plan), encoding='utf-8')
        return entry.run_development_task(self.path, self.cfg, self.root, lambda *_: None)

    def test_one_approval_two_chained_steps_and_no_replay(self):
        self.assertEqual(self.run_plan(), 0)
        status = json.loads(entry.latest_task_status(self.status).read_bytes())
        self.assertEqual(status['state'], 'G5_COMPLETE')
        self.assertEqual(status['g6'], 'PENDING')
        self.assertEqual([step['source_identity'] for step in status['steps']],
                         [digest({'fixture': str(i) * 64}) for i in (2, 3)])
        self.assertEqual(entry.read_source_checkpoint(self.cfg, self.root), (self.identity, '4' * 64))
        self.prompt.assert_called_once()
        with self.assertRaisesRegex(ValueError, 'consumed'):
            self.run_plan()
        self.assertEqual(len(self.calls), 2)

    def test_source_chain_mismatch_stops_the_next_step(self):
        self.plan['steps'][1]['authorization'] = self.plan['steps'][0]['authorization']
        with self.assertRaisesRegex(ValueError, 'preimage differs'):
            self.run_plan()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(json.loads(entry.latest_task_status(self.status).read_bytes())['state'], 'BLOCK')

    def test_changed_policy_or_input_fails_before_authentication(self):
        (self.control / 'profile-2.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            self.run_plan()
        self.cfg['allow_recovery'] = True
        with self.assertRaisesRegex(ValueError, 'policy differs'):
            self.run_plan()
        self.prompt.assert_not_called()
        self.assertFalse(self.status.exists())

    def test_expired_task_fails_before_prompt(self):
        self.plan['expires_utc'] = int(time.time()) - 1
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.run_plan()
        self.prompt.assert_not_called()

    def test_direct_worktree_drift_is_rejected_even_if_plan_matches_it(self):
        self.identity = '9' * 64
        self.plan['initial_source_identity'] = self.identity
        with self.assertRaisesRegex(ValueError, 'protected workspace checkpoint'):
            self.run_plan()
        self.prompt.assert_not_called()

    def test_index_drift_blocks_same_worktree_hash(self):
        self.index.return_value = '8' * 64
        with self.assertRaisesRegex(ValueError, 'protected workspace checkpoint'):
            self.run_plan()
        self.prompt.assert_not_called()

    def test_policy_selects_worktree_without_replacing_runtime_inventory(self):
        original = {'root': 'first', 'gitdir': 'first-meta', 'git': 'pinned.exe',
                    'git_sha256': 'fixed', 'git_libraries': {}}
        selected = dict(original, root='second', gitdir='second-meta')
        cfg = {'schema': 'hg-codex-orchestrator-v2', 'root': 'second', 'workspace_git': selected}
        self.assertEqual(entry.workspace_git_binding({'git': original}, cfg), selected)
        cfg['workspace_git'] = dict(selected, git='arbitrary.exe')
        with self.assertRaisesRegex(ValueError, 'binding differ'):
            entry.workspace_git_binding({'git': original}, cfg)

    def test_task_g6_requires_latest_complete_receipt_and_ordered_g5_evidence(self):
        self.run_plan()
        pin = hashlib.sha256(entry.latest_task_status(self.status).read_bytes()).hexdigest()
        argv = ['--task-decision', 'ACCEPT', '--task-id', 'fixture-task', '--expected-task-receipt', pin]

        def decide(directory, certificate, decision, *, task_pin, recheck_task):
            self.assertEqual(directory, self.calls[-1])
            self.assertEqual(task_pin, pin)
            recheck_task()
            return {'decision': decision}

        with patch('orchestrator.human_acceptance.issue_interactive_acceptance', side_effect=decide) as decision:
            with self.assertRaisesRegex(ValueError, 'ineligible'):
                self.invoke_managed([*argv[:-1], '0' * 64], self.cfg, self.root)
            decision.assert_not_called()
            self.index.return_value = '8' * 64
            with self.assertRaisesRegex(ValueError, 'Git index changed'):
                self.invoke_managed(argv, self.cfg, self.root)
            self.index.return_value = '4' * 64
            self.assertEqual(self.invoke_managed(argv, self.cfg, self.root), 0)
            with self.assertRaisesRegex(ValueError, 'ineligible'):
                self.invoke_managed(argv, self.cfg, self.root)
        self.assertEqual(json.loads(entry.latest_task_status(self.status).read_bytes())['g6'], 'ACCEPT')

    @unittest.skipUnless(os.name == 'nt', 'Windows file sharing')
    def test_status_reader_does_not_block_atomic_publication(self):
        self.status.mkdir()
        first = self.status / '000000000001.json'
        first.write_bytes(b'first receipt')
        new = self.status / 'next.pending'
        new.write_bytes(b'next receipt')
        with locked_windows_path(first):
            os.replace(new, self.status / '000000000002.json')
            self.assertEqual(first.read_bytes(), b'first receipt')
        self.assertEqual(entry.latest_task_status(self.status).read_bytes(), b'next receipt')
