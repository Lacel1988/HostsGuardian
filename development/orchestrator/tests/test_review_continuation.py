"""Offline continuation tests. No Developer or Reviewer process is started."""
import copy
from itertools import cycle
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orchestrator import review_continuation as continuation
from orchestrator.decisions import ExecutionFailure
from orchestrator.ledger import canonical, evidence_hash
from tests import test_mandatory_review as fixtures


class ReviewContinuationTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(temp).resolve()
        source = root / 'source'
        source.mkdir()
        (source / '.git').touch()
        _, events, summary = fixtures.MandatoryReviewClosureTests.synthetic_evidence(
            SimpleNamespace(root=source))
        self.review = summary['review']
        self.events = events[:-2]
        failed = copy.deepcopy(events[-1])
        failed['state'] = failed['task']['state'] = 'FAILED'
        failed['result']['to'] = 'FAILED'
        self.events.append(failed)
        parent_dir = root / 'original'
        parent_dir.mkdir()
        self.parent = parent_dir / 'events.jsonl'
        self.output = root / ('a' * 32)
        self.budget = {'total_timeout_seconds': 20, 'max_attempts': 1, 'retry_transient': False}
        self.auth = {'schema': continuation.SCHEMA, 'id': 'new-review-permission', 'operator_ref': 'approved',
                     'parent_ledger': str(self.parent), 'parent_task_id': self.events[0]['task_id'],
                     'run_id': self.output.name, 'output': str(self.output),
                     'budget_identity': evidence_hash(self.budget)}
        self.plan = {**self.review['authorization'], 'id': self.auth['id'], 'evidence_refs': ['approved'],
                     'package': str(root / 'packet'), 'codex_home': str(root / 'runtime'),
                     'executable': str(root / 'codex.exe')}
        self.write_parent()
        self.plan['binding_identity'] = evidence_hash(continuation.continuation_binding(
            {'binding': self.events[0]['run_binding']}, self.auth))
        self.auth['plan_identity'] = evidence_hash(self.plan)
        self.source_identity = self.enterContext(patch.object(continuation, 'source_identity', return_value='2' * 64))
        self.index = self.enterContext(patch.object(continuation, 'revalidation_git_state',
                                                   return_value=(None, '4' * 64, None)))
        self.enterContext(patch('orchestrator.reviewer.source_identity', return_value='2' * 64))
        self.enterContext(patch('subprocess.Popen', side_effect=AssertionError('no child process')))
        self.enterContext(patch('orchestrator.managed.run_operation', side_effect=AssertionError('no Developer')))
        self.enterContext(patch('orchestrator.development.subprocess.check_output',
                                side_effect=cycle((str(root / 'git-data').encode(),
                                                   ('worktree ' + str(source) + '\0').encode()))))
        self.enterContext(patch('orchestrator.reviewer.check_config'))
        self.enterContext(patch('orchestrator.reviewer.packet', return_value=self.review['packet']))
        fixture = self

        class OfflineAdapter:
            evidence_origin = 'live'  # Synthetic input for the mandatory-validator test.

            def __init__(self, plan):
                fixture.adapter_calls += 1

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def review(self, request, schema):
                result = dict(fixture.review['result'])
                if not fixture.replay:
                    result.update({key: request[key] for key in (
                        'task_id', 'binding_identity', 'package_sha256', 'execution_sha256')})
                if fixture.invalid:
                    result['uncertainties'] = ['unresolved']
                return result

            def independence_receipt(self, request, result):
                return {**fixture.review['independence'], 'result_sha256': evidence_hash(result),
                        **{key: request[key] for key in (
                            'task_id', 'binding_identity', 'package_sha256', 'execution_sha256')}}

        self.replay = self.invalid = False
        self.adapter_calls = 0
        self.enterContext(patch('orchestrator.reviewer.StdioReviewer', OfflineAdapter))

    def write_parent(self):
        previous = '0' * 64
        for sequence, event in enumerate(self.events, 1):
            event.pop('event_hash', None)
            event.update(sequence=sequence, previous_hash=previous)
            previous = event['event_hash'] = evidence_hash(event)
        raw = ''.join(canonical(event) + '\n' for event in self.events).encode()
        self.parent.write_bytes(raw)
        self.auth['parent_sha256'] = continuation.sha(raw)

    def dispatch(self):
        return continuation.run(self.auth, self.plan, self.budget,
                                started=time.monotonic(), cancel=threading.Event())

    def test_continuation_receipt_and_immutable_parent(self):
        before = self.parent.read_bytes()
        receipt = self.dispatch()
        self.assertEqual(receipt['schema'], continuation.RECEIPT)
        self.assertEqual(receipt['g6'], 'PENDING')
        self.assertEqual(receipt['parent_task_id'], self.auth['parent_task_id'])
        self.assertEqual(self.parent.read_bytes(), before)
        self.assertEqual(self.adapter_calls, 1)
        self.assertFalse((self.output / 'completion.json').exists())
        path = self.output / 'review-receipt.json'
        anchor = continuation.sha(path.read_bytes())
        self.assertEqual(continuation.verify_receipt(self.auth, self.plan, self.budget, anchor), receipt)
        with self.assertRaisesRegex(ValueError, 'receipt pin'):
            continuation.verify_receipt(self.auth, self.plan, self.budget, '0' * 64)

    def test_same_authorization_cannot_replay(self):
        self.dispatch()
        with self.assertRaises(FileExistsError):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 1)

    def test_source_and_index_drift(self):
        self.source_identity.return_value = '7' * 64
        with self.assertRaisesRegex(ValueError, 'Source or HEAD'):
            self.dispatch()
        self.source_identity.return_value = '2' * 64
        self.index.return_value = (None, '8' * 64, None)
        with self.assertRaisesRegex(ValueError, 'Index changed'):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 0)

    def test_semantically_false_g4_rejected_even_with_matching_anchor(self):
        next(event for event in self.events if event['event'] == 'G4_REVALIDATION')['result']['status'] = 'FAIL'
        self.write_parent()
        with self.assertRaisesRegex(ValueError, 'invalid G4'):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 0)

    def test_missing_approval_and_wrong_parent_anchor(self):
        self.auth['operator_ref'] = ''
        with self.assertRaisesRegex(ValueError, 'authorization required'):
            self.dispatch()
        self.auth['operator_ref'] = 'approved'
        self.auth['parent_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'trusted anchor'):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 0)

    def test_original_reviewer_result_cannot_replay(self):
        self.replay = True
        with self.assertRaises(ExecutionFailure):
            self.dispatch()
        self.assertFalse((self.output / 'review-receipt.json').exists())

    def test_invalid_reviewer_result_consumes_attempt(self):
        self.invalid = True
        with self.assertRaises(ExecutionFailure):
            self.dispatch()
        self.assertFalse((self.output / 'review-receipt.json').exists())
        with self.assertRaises(FileExistsError):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 1)

    def test_expired_or_cancelled_budget_blocks_before_review(self):
        cancel = threading.Event()
        with self.assertRaises(ExecutionFailure) as expired:
            continuation.run(self.auth, self.plan, self.budget, started=time.monotonic() - 30, cancel=cancel)
        self.assertEqual(expired.exception.decision.reason_code, 'G3_DEADLINE')
        cancel.set()
        with self.assertRaises(ExecutionFailure) as cancelled:
            continuation.run(self.auth, self.plan, self.budget, started=time.monotonic(), cancel=cancel)
        self.assertEqual(cancelled.exception.decision.reason_code, 'G3_CANCELLED')
        self.assertEqual(self.adapter_calls, 0)

    def test_drift_after_review_prevents_receipt(self):
        self.source_identity.side_effect = ['2' * 64, '2' * 64, '7' * 64]
        with self.assertRaisesRegex(ValueError, 'Source or HEAD'):
            self.dispatch()
        self.assertEqual(self.adapter_calls, 1)
        self.assertFalse((self.output / 'review-receipt.json').exists())
