"""Mandatory-policy tests on synthetic receipts, NOT live model/E2E evidence."""
import contextlib
import io
import json
import unittest
import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests import test_g5 as g5fixtures
from tests.mandatory_review_fixture import synthetic_pass_findings
from orchestrator import managed
from orchestrator.ledger import Ledger, canonical, evidence_hash, WORKFLOW_POLICY, COMPLETION_SCHEMA
from orchestrator.human_acceptance import verify_human_acceptance
from orchestrator.reviewer import sha
from orchestrator.model import Result


class MandatoryReviewTests(unittest.TestCase):
    setUpClass = classmethod(g5fixtures.G5Tests.setUpClass.__func__)
    tearDownClass = classmethod(g5fixtures.G5Tests.tearDownClass.__func__)
    setUp = g5fixtures.G5Tests.setUp
    restore = g5fixtures.G5Tests.restore
    verify = g5fixtures.G5Tests.verify
    resign = g5fixtures.G5Tests.resign

    def cert_change(self, mutate):
        path = self.root / 'completion.json'
        cert = json.loads(path.read_bytes())
        mutate(cert)
        path.write_bytes((canonical(cert) + '\n').encode())
        self.anchor = sha(path.read_bytes())

    def review_change(self, mutate):
        events = Ledger.read(self.root / 'events.jsonl')
        record = next(e['result'] for e in events if e['event'] == 'REVIEW_RESULT')
        mutate(record)
        data = record['packet']
        data['contents']['manifest.json'] = canonical(data['manifest'])
        data['hashes']['manifest.json'] = sha(data['contents']['manifest.json'].encode())
        record['authorization']['manifest_sha256'] = data['hashes']['manifest.json']
        record['result']['package_sha256'] = evidence_hash(data)
        for ref in record['result']['evidence_refs']:
            if ref['file'] == 'manifest.json':
                ref['sha256'] = data['hashes']['manifest.json']
        if 'independence' in record:
            record['independence']['result_sha256'] = evidence_hash(record['result'])
            record['independence']['package_sha256'] = evidence_hash(data)
        for event in events:
            if event['event'] == 'REVIEW_RESULT':
                event['result'] = record
            elif event['event'] == 'REVIEW_START':
                event['result']['authorization'] = record['authorization']
                event['result']['package_sha256'] = evidence_hash(data)
        self.resign(lambda target: target.__setitem__(slice(None), events),
                    lambda summary: summary.update(review=record))
        self.cert_change(lambda cert: cert.update(review_identity=evidence_hash(record),
                            independence_identity=evidence_hash(record.get('independence'))))

    def missing_review(self):
        self.resign(lambda events: events.__setitem__(slice(None),
                    [e for e in events if e['event'] not in {'REVIEW_START', 'REVIEW_RESULT'}]),
                    lambda summary: summary.pop('review', None))
        self.cert_change(lambda cert: [cert.pop(k, None) for k in ('review_identity', 'independence_identity')])

    def test_positive_synthetic_independent_pass_and_g6_pending(self):
        self.assertEqual(self.verify()['status'], 'PASS')
        cert = json.loads((self.root / 'completion.json').read_bytes())
        self.assertEqual(cert['schema'], COMPLETION_SCHEMA)
        self.assertEqual(cert['workflow_policy'], WORKFLOW_POLICY)
        self.assertEqual(len(cert['review_identity']), 64)
        self.assertEqual(len(cert['independence_identity']), 64)
        report = verify_human_acceptance(self.root, self.anchor)
        self.assertEqual(report['status'], 'PENDING')
        self.assertTrue(report['required'])

    def test_missing_review_blocks_even_after_resealing(self):
        self.missing_review()
        self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_fail_and_inconclusive_block_even_with_consistent_hashes(self):
        for verdict in ('FAIL', 'INCONCLUSIVE'):
            self.restore()
            def change(record):
                result = record['result']; result['verdict'] = verdict
                result['uncertainties'] = ['Synthetic uncertainty']
                if verdict == 'FAIL':
                    result['findings'] = [{'id': 'F1', 'severity': 'low', 'classification': 'fact',
                        'description': 'Synthetic policy case', 'evidence_refs': result['evidence_refs']}]
            self.review_change(change)
            self.assertEqual(self.verify()['status'], 'BLOCK', verdict)

    def test_stale_source_and_wrong_revision_block(self):
        for field, value in [('source_identity', '0' * 64), ('revision', '0' * 40)]:
            self.restore()
            self.review_change(lambda record: record['packet']['manifest'].update({field: value}))
            self.assertEqual(self.verify()['status'], 'BLOCK', field)

    def test_wrong_task_and_reference_hash_block(self):
        self.review_change(lambda record: record['result'].update(task_id='another-task'))
        self.assertEqual(self.verify()['status'], 'BLOCK')
        self.restore()
        self.review_change(lambda record: record['packet']['hashes'].update({'source.txt': '0' * 64}))
        self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_fixture_origin_blocks_with_otherwise_valid_receipt(self):
        self.review_change(lambda record: record['runtime'].update(evidence_origin='fixture'))
        self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_role_name_alone_and_unbound_independence_block(self):
        changes = [lambda record: record.pop('independence'),
                   lambda record: record['independence'].update(reviewer_pid=record['independence']['developer_pid']),
                   lambda record: record['independence'].update(task_id='another-task'),
                   lambda record: record['independence'].pop('turn_id'),
                   lambda record: record['independence'].update(config_sha256='0' * 64)]
        for change in changes:
            self.restore(); self.review_change(change)
            self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_legacy_certificate_cannot_be_upgraded_by_trusted_hash(self):
        self.cert_change(lambda cert: cert.update(schema='hg-managed-completion-v1'))
        self.assertEqual(self.verify()['status'], 'BLOCK')
        self.assertEqual(self.verify(False)['status'], 'BLOCK')

    def test_missing_or_forged_policy_is_rejected_on_certificate_and_summary(self):
        for value in (None, 'hg-mandatory-independent-review-v999'):
            self.restore()
            self.cert_change(lambda cert: cert.update(workflow_policy=value))
            self.assertEqual(self.verify()['status'], 'BLOCK')
            self.restore()
            self.resign(mutate_summary=lambda summary: summary.update(workflow_policy=value))
            self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_g6_diff_check_cannot_accept_missing_review_or_reused_invalid_certificate(self):
        self.missing_review()
        for _ in range(2):
            self.assertEqual(verify_human_acceptance(self.root, self.anchor)['status'], 'BLOCK')
            self.assertEqual(verify_human_acceptance(self.root, self.anchor,
                             self.root / 'unused-operator-record.json', '0' * 64)['status'], 'BLOCK')

    def test_read_only_verification_and_inspect_do_not_dispatch(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        with patch('subprocess.Popen', side_effect=AssertionError('No process permitted')):
            self.assertEqual(self.verify()['status'], 'PASS')
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})
        args = self.fixture.inputs(diff=True)
        def path(flag): return args[args.index(flag) + 1]
        with patch('orchestrator.managed.run_operation', side_effect=AssertionError('No dispatch')), contextlib.redirect_stdout(io.StringIO()) as out:
            code = managed.main(['--inspect', '--profile', path('--profile'), '--request', path('--request')])
        self.assertEqual(code, 0)
        self.assertIs(json.loads(out.getvalue())['dispatch'], False)

    def test_managed_missing_review_still_checks_g1_g4_but_never_seals_success(self):
        args = self.fixture.inputs(diff=True)
        destination = self.fixture.base / 'missing-review-execution'
        args[args.index('--artifacts') + 1] = str(destination)
        with patch('orchestrator.reviewer.StdioReviewer', side_effect=AssertionError('No Reviewer allowed')), contextlib.redirect_stdout(io.StringIO()):
            code = managed.main(args)
        self.assertEqual(code, 1)
        events = Ledger.read(destination / 'events.jsonl')
        self.assertTrue(any(e['event'] == 'G4_REVALIDATION' and e['result']['status'] == 'PASS' for e in events))
        self.assertFalse((destination / 'completion.json').exists())
        summary = json.loads((destination / 'summary.json').read_bytes())
        self.assertEqual(summary['dispatch_decision']['policy_ids'], ['G5'])


class MandatoryReviewClosureTests(unittest.TestCase):
    """Synthetic evidence only: no Git, worker dispatch, App Server or model.

    Existing MandatoryReviewTests cover wrong-task fields, legacy schemas,
    policy values and invalid-certificate G6 reuse. These cases close the
    direct-finalizer, resealed certificate and cross-run receipt gaps.
    """

    restore = MandatoryReviewTests.restore
    verify = MandatoryReviewTests.verify
    resign = MandatoryReviewTests.resign
    cert_change = MandatoryReviewTests.cert_change

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hg-review-closure-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Fail immediately if this isolated fixture ever starts executing work.
        for target in ('subprocess.Popen', 'orchestrator.managed.run_operation',
                       'orchestrator.reviewer.StdioReviewer'):
            guard = patch(target, side_effect=AssertionError('Offline evidence test only'))
            guard.start()
            self.addCleanup(guard.stop)
        self.binding, self.events, self.summary = self.synthetic_evidence()
        self.write_bundle()
        self.original = {name: (self.root / name).read_bytes()
                         for name in ('events.jsonl', 'summary.json', 'completion.json')}
        self.original_anchor = self.anchor
        self.assertEqual(self.verify()['status'], 'PASS', 'Synthetic positive control')

    def synthetic_evidence(self):
        from orchestrator.reviewer import VERSION
        operation = {'name': 'diff-check', 'argv': ['git', '--no-optional-locks', 'diff', '--check'],
                     'cwd': str(self.root), 'timeout': 20, 'category': 'owned-development'}
        binding = {'operation': operation, 'payload_sha256': None,
                   'operation_identity': evidence_hash({'operation': operation, 'payload_sha256': None}),
                   'profile_identity': '1' * 64, 'source_identity': '2' * 64,
                   'profile_version': 'synthetic-v1', 'canonical_cwd': str(self.root),
                   'workspace': {'root': str(self.root), 'branch': 'codex/synthetic', 'baseline': 'a' * 40}}
        binding['authorization'] = {'id': 'synthetic-developer-permission', 'evidence_refs': ['synthetic'],
                                    **{k: binding[k] for k in ('operation_identity', 'profile_identity', 'source_identity')}}
        binding['authorization_identity'] = evidence_hash(binding['authorization'])
        budget = {'attempts': 1, 'max_attempts': 1, 'total_timeout_seconds': 30,
                  'retry_transient': False, 'elapsed_seconds': 0.1}
        guard = {'status': 'PASS', 'reason_code': 'DISPATCH_AUTHORIZED', 'policy_ids': ['G1', 'G2'],
                 'source_identity': binding['source_identity'], 'policy_version': binding['profile_version'],
                 'managed_boundary': 'local-development-worker.run',
                 'evidence_refs': [prefix + binding[key] for prefix, key in
                                   [('operation-sha256:', 'operation_identity'),
                                    ('source-sha256:', 'source_identity'), ('profile-sha256:', 'profile_identity')]]}
        g4 = {'status': 'PASS', 'policy_ids': ['G4'], 'reason_code': 'POSTCONDITIONS_VERIFIED',
              'managed_boundary': 'managed-post-execution', 'policy_version': binding['profile_version'],
              'source_identity': binding['source_identity'],
              'evidence_refs': ['operation-sha256:' + binding['operation_identity'],
                                'before-source-sha256:' + binding['source_identity'],
                                'after-source-sha256:' + binding['source_identity'],
                                'expected-targets-sha256:' + '3' * 64, 'index-sha256:' + '4' * 64]}
        actual = {'outcome': 'SUCCESS', 'exit_code': 0, 'stdout': '', 'stderr': '',
                  'elapsed': 0.01, 'reason': '', 'dispatched': True, 'failure_code': ''}
        command = {**actual, 'operation': operation['name'], 'worker': 'SyntheticDeveloper',
                   'binding': binding, 'attempt': 1}
        task = {'id': 'synthetic-task-A', 'state': 'PLANNING',
                'steps': [{'worker': 'SyntheticDeveloper', **operation}], 'results': [command]}
        events = []

        def event(kind, value, worker='SyntheticDeveloper'):
            events.append({'task_id': task['id'], 'task': json.loads(canonical(task)),
                           'state': task['state'], 'event': kind, 'worker': worker,
                           'result': value, 'run_binding': binding})

        def transition(state):
            previous = task['state']; task['state'] = state
            event('TRANSITION', {'from': previous, 'to': state})

        event('CREATED', None)
        transition('QUEUED'); transition('RUNNING')
        event('COMMAND_START', operation)
        event('G3_ATTEMPT', {**budget, 'binding': binding, 'attempt': 1})
        event('GOVERNANCE_DECISION', {**guard, 'binding': binding, 'attempt': 1})
        event('G3_ATTEMPT_RESULT', {**budget, **actual, 'binding': binding, 'attempt': 1,
                                   'result_identity': evidence_hash(actual)})
        event('G4_REVALIDATION', {**g4, 'binding': binding, 'attempt': 1})
        event('COMMAND_RESULT', command)
        transition('VERIFYING')
        manifest = {'schema': VERSION, 'revision': binding['workspace']['baseline'],
                    'source_identity': g4['source_identity'], 'files': []}
        text = canonical(manifest)
        packet = {'manifest': manifest, 'contents': {'manifest.json': text},
                  'hashes': {'manifest.json': sha(text.encode())}}
        authorization = {'schema': VERSION, 'id': 'synthetic-review-permission',
                         'input_origin': 'operator-reviewed', 'evidence_refs': ['synthetic'],
                         'binding_identity': evidence_hash(binding), 'manifest_sha256': sha(text.encode()),
                         'config_sha256': '5' * 64, 'executable_sha256': '6' * 64}
        execution = {'result': command, 'g4': g4}
        ref = {'file': 'manifest.json', 'revision': manifest['revision'],
               'sha256': sha(text.encode()), 'line': 1, 'quote': VERSION}
        result = {'schema_version': VERSION, 'task_id': task['id'], 'binding_identity': evidence_hash(binding),
                  'package_sha256': evidence_hash(packet), 'execution_sha256': evidence_hash(execution),
                  'verdict': 'PASS', 'findings': synthetic_pass_findings(ref), 'uncertainties': [],
                  'recommended_action': 'NONE', 'evidence_refs': [ref]}
        receipt = {'schema': 'hg-reviewer-independence-v1', 'workflow_policy': WORKFLOW_POLICY,
                   **{k: result[k] for k in ('task_id', 'binding_identity', 'package_sha256', 'execution_sha256')},
                   'result_sha256': evidence_hash(result), 'config_sha256': authorization['config_sha256'],
                   'executable_sha256': authorization['executable_sha256'], 'developer_pid': 111,
                   'reviewer_pid': 222, 'thread_id': 'synthetic-thread', 'turn_id': 'synthetic-turn'}
        review = {'authorization': authorization, 'packet': packet, 'execution': execution, 'result': result,
                  'independence': receipt, 'runtime': {'transport': 'codex-app-server', 'auth': 'chatgpt',
                   'profile': 'reviewer', 'sandbox': 'mxc', 'network': False, 'external_tools': 0,
                   'tool_calls': 0, 'evidence_origin': 'live'}}  # Simulated field, NOT live evidence.
        event('REVIEW_START', {'task_id': task['id'], 'authorization': authorization,
                               'package_sha256': evidence_hash(packet)}, 'IndependentReviewer')
        event('REVIEW_RESULT', review, 'IndependentReviewer')
        transition('COMPLETE')
        summary = {'workflow_policy': WORKFLOW_POLICY, 'review': review, 'completion': 'CERTIFICATE_REQUIRED',
                   'task': task, 'revalidation': g4, 'dispatch_decision': guard, 'g3': budget}
        return binding, events, summary

    def write_bundle(self):
        previous = '0' * 64
        for index, event in enumerate(self.events, 1):
            event.pop('event_hash', None)
            event.update(sequence=index, previous_hash=previous)
            previous = event['event_hash'] = evidence_hash(event)
        raw = ''.join(canonical(event) + '\n' for event in self.events).encode()
        summary_raw = canonical(self.summary).encode()
        facts = Ledger._validate(self.events, self.binding, self.summary)
        certificate = {'schema': COMPLETION_SCHEMA, 'status': 'PASS', **facts,
                       'ledger_sha256': sha(raw), 'summary_sha256': sha(summary_raw),
                       'ledger_events': len(self.events), 'chain_head': previous}
        for name, content in [('events.jsonl', raw), ('summary.json', summary_raw),
                              ('completion.json', canonical(certificate).encode())]:
            (self.root / name).write_bytes(content)
        self.anchor = sha((self.root / 'completion.json').read_bytes())

    def test_direct_finalizer_without_review_rejects_before_certificate_write(self):
        # Keep valid G1-G4, exact live result and COMPLETE; remove only review.
        MandatoryReviewTests.missing_review(self)
        raw = (self.root / 'events.jsonl').read_bytes()
        events = Ledger._events(raw)
        summary = json.loads((self.root / 'summary.json').read_bytes())
        command = next(e['result'] for e in events if e['event'] == 'COMMAND_RESULT')
        actual = {k: command[k] for k in Result.__dataclass_fields__}
        writer = object.__new__(Ledger)
        writer.path, writer.binding = self.root / 'events.jsonl', self.binding
        writer.raw_hash, writer.sequence, writer.head = hashlib.sha256(raw), len(events), events[-1]['event_hash']
        (self.root / 'completion.json').unlink()
        # Prove G1-G4 and the live-result anchor are valid before probing G5.
        Ledger._validate(events[:-1], self.binding, result=actual)
        original_open = Path.open

        def read_only_open(path, mode='r', *args, **kwargs):
            if any(flag in mode for flag in ('w', 'a', 'x', '+')):
                raise AssertionError('No certificate write permitted')
            return original_open(path, mode, *args, **kwargs)

        with patch.object(Path, 'open', read_only_open):
            with self.assertRaisesRegex(ValueError, '^Independent review required for workflow completion$'):
                writer.finalize_managed(self.root / 'summary.json', summary, actual)
        self.assertFalse((self.root / 'completion.json').exists())

    def test_certificate_review_facts_rejected_with_recomputed_trusted_anchor(self):
        for field in ('review_identity', 'independence_identity'):
            with self.subTest(field=field):
                self.restore()
                self.cert_change(lambda cert: cert.update({field: '0' * 64}))
                self.assertNotEqual(self.anchor, self.original_anchor)
                self.assertEqual(self.verify()['status'], 'BLOCK')

    def test_receipt_cannot_be_reused_after_whole_task_rebinding_and_resealing(self):
        # Unlike the existing single-field wrong-task test, rebind every task
        # reference and result digest except the saved receipt from task A.
        def rebind(events):
            for event in events:
                event['task_id'] = event['task']['id'] = 'synthetic-task-B'
                if event['event'] in {'REVIEW_START', 'REVIEW_RESULT'}:
                    value = event['result']
                    if event['event'] == 'REVIEW_START':
                        value['task_id'] = 'synthetic-task-B'
                    else:
                        value['result']['task_id'] = 'synthetic-task-B'
        def summary_change(summary):
            summary['task']['id'] = 'synthetic-task-B'
            summary['review']['result']['task_id'] = 'synthetic-task-B'
        self.resign(rebind, summary_change)
        review = json.loads((self.root / 'summary.json').read_bytes())['review']
        self.cert_change(lambda cert: cert.update(task_id='synthetic-task-B', review_identity=evidence_hash(review)))
        self.assertEqual(review['independence']['task_id'], 'synthetic-task-A')
        from orchestrator.reviewer import validate_record
        execution = review['execution']
        # The rebound review itself is valid; only the old receipt must fail.
        validate_record(review, self.binding, execution['g4'], 'synthetic-task-B', execution['result'])
        with self.assertRaisesRegex(ValueError, '^Independent process receipt missing/misbound$'):
            validate_record(review, self.binding, execution['g4'], 'synthetic-task-B',
                            execution['result'], mandatory=True)
        self.assertEqual(self.verify()['status'], 'BLOCK')
        # The same fully reanchored invalid bundle must not reach G6 acceptance.
        self.assertEqual(verify_human_acceptance(self.root, self.anchor)['status'], 'BLOCK')

    def test_absent_certificate_and_receipt_policy_bindings_block_after_resealing(self):
        # Existing tests cover legacy schema and null/unknown policy values;
        # these cover genuinely absent mandatory keys, with a fresh anchor.
        for field in ('workflow_policy', 'review_identity', 'independence_identity'):
            with self.subTest(certificate_field=field):
                self.restore()
                self.cert_change(lambda cert: cert.pop(field))
                self.assertEqual(self.verify()['status'], 'BLOCK')
        self.restore()
        MandatoryReviewTests.review_change(self, lambda review: review['independence'].pop('workflow_policy'))
        self.assertEqual(self.verify()['status'], 'BLOCK')
