"""Managed integration fixtures; no model, SSH, MXC setup or credential access.

The real standalone pilot remains separate evidence. Fixture attestations are
explicitly labeled; these tests do not certify OS sandbox enforcement.
"""
import json
from pathlib import Path
import queue
import io
import threading
import subprocess
import unittest
import tempfile
import contextlib
from types import SimpleNamespace
from unittest.mock import patch, Mock

import acceptance_g4
from tests.mandatory_review_fixture import SyntheticReviewer, synthetic_pass_findings
from orchestrator import managed, reviewer
from orchestrator.governance import Authorization, ManagedDevelopmentWorker, Profile, source_identity
from orchestrator.ledger import Ledger, canonical, evidence_hash
from orchestrator.human_acceptance import verify_human_acceptance
from orchestrator.model import Operation
from orchestrator.budget import ExecutionBudget
from orchestrator.decisions import ExecutionFailure


class PassContractDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        contents = {'manifest.json': reviewer.VERSION}
        self.packet = {
            'manifest': {'revision': 'a' * 40},
            'contents': contents,
            'hashes': {name: reviewer.sha(text.encode()) for name, text in contents.items()},
        }
        self.request = dict(schema_version=reviewer.VERSION, task_id='contract-fixture',
                            binding_identity='b' * 64, execution_sha256='c' * 64,
                            package_sha256=evidence_hash(self.packet), packet=self.packet)

    def validate(self, result):
        reviewer.validate_result(result, self.packet, self.request['task_id'],
                                 self.request['binding_identity'], self.request['execution_sha256'])

    def test_pass_contract_diagnostics(self):
        self.validate(SyntheticReviewer(None).review(self.request, None))
        for criterion in ('requirements', 'necessity', 'complexity', 'reuse'):
            with self.subTest(missing=criterion):
                result = SyntheticReviewer(None).review(self.request, None)
                result['findings'] = [f for f in result['findings'] if f['id'] != criterion]
                with self.assertRaises(reviewer.ReviewViolation) as caught:
                    self.validate(result)
                self.assertEqual(str(caught.exception), f'{criterion}: missing')
        for field, value, expected in (
            ('severity', 'low', 'requirements: severity'),
            ('classification', 'hypothesis', 'requirements: classification'),
            ('description', 'PASS: ', 'requirements: description'),
            ('evidence_refs', [], 'Review schema array length'),
        ):
            with self.subTest(field=field):
                result = SyntheticReviewer(None).review(self.request, None)
                result['findings'][0][field] = value
                with self.assertRaises(reviewer.ReviewViolation) as caught:
                    self.validate(result)
                self.assertEqual(str(caught.exception), expected)
        for field, value, expected in (
            ('sha256', 'd' * 64, 'Reference hash mismatch'),
            ('quote', 'fixture-secret-not-an-evidence-quote', 'Review quote/line mismatch'),
        ):
            with self.subTest(reference_field=field):
                result = SyntheticReviewer(None).review(self.request, None)
                result['findings'][0]['evidence_refs'][0][field] = value
                with self.assertRaises(reviewer.ReviewViolation) as caught:
                    self.validate(result)
                self.assertEqual(str(caught.exception), expected)
        result = SyntheticReviewer(None).review(self.request, None)
        result['uncertainties'] = ['fixture-secret']
        with self.assertRaises(reviewer.ReviewViolation) as caught:
            self.validate(result)
        self.assertEqual(str(caught.exception), 'uncertainties: nonempty')

    def test_first_error_order_does_not_depend_on_response_order(self):
        result = SyntheticReviewer(None).review(self.request, None)
        result['findings'].reverse()
        for finding in result['findings']:
            finding.update(severity='low', classification='hypothesis')
        with self.assertRaises(reviewer.ReviewViolation) as caught:
            self.validate(result)
        self.assertEqual(str(caught.exception), 'requirements: severity')
        result['uncertainties'] = ['fixture-secret']
        with self.assertRaises(reviewer.ReviewViolation) as caught:
            self.validate(result)
        self.assertEqual(str(caught.exception), 'uncertainties: nonempty')


class FakeReviewer:
    evidence_origin = 'fixture'
    calls = 0
    verdict = 'INCONCLUSIVE'
    mutate = None
    fail = False

    def __init__(self, plan):
        self.plan = plan

    def __enter__(self):
        type(self).calls += 1
        if type(self).fail:
            raise OSError('fixture start failure')
        return self

    def __exit__(self, *args):
        pass

    def review(self, request, schema):
        data = request['packet']
        ref = {'file': 'source.txt', 'revision': data['manifest']['revision'],
               'sha256': data['hashes']['source.txt'], 'line': 1, 'quote': 'original'}
        result = {k: request[k] for k in ('schema_version', 'task_id', 'binding_identity', 'package_sha256', 'execution_sha256')}
        result.update(verdict=type(self).verdict, evidence_refs=[ref], findings=[],
                      uncertainties=['Fixture requirements are incomplete.'], recommended_action='NONE')
        if type(self).verdict == 'PASS':
            result.update(findings=synthetic_pass_findings(ref), uncertainties=[])
        elif type(self).verdict == 'FAIL':
            result['findings'] = [{'id': 'F1', 'classification': 'fact', 'severity': 'low',
                'description': 'Synthetic finding, not a product defect.', 'evidence_refs': [ref]}]
            result['recommended_action'] = 'FIX'
        if type(self).mutate:
            return type(self).mutate(self, result)
        return result


class ReviewerRunPreparationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='hg-reviewer-prepare-')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.approved = self.base / 'approved'
        self.approved.mkdir()
        self.source_root = self.base / 'source-worktree'
        self.source_root.mkdir()
        home, old_packet, source = (self.base / name for name in ('old-runtime', 'old-packet', 'packet-input'))
        for directory in (home, old_packet, source):
            directory.mkdir()
        for directory in (old_packet, source):
            (directory / 'source.txt').write_bytes(b'pass\n')
            manifest = {'schema': reviewer.VERSION, 'revision': 'a' * 40, 'source_identity': 'b' * 64,
                        'files': [{'name': 'source.txt', 'sha256': reviewer.sha(b'pass\n')}]}
            (directory / 'manifest.json').write_text(canonical(manifest), encoding='utf-8')
        config = f"""web_search = 'disabled'
forced_login_method = 'chatgpt'
default_permissions = 'reviewer'
approval_policy = 'never'
[windows]
sandbox = 'mxc'
[permissions.reviewer]
extends = ':read-only'
[permissions.reviewer.filesystem]
':root' = 'deny'
':minimal' = 'read'
'{old_packet}' = 'read'
'{home / 'auth.json'}' = 'deny'
[permissions.reviewer.network]
enabled = false
[plugins._default]
enabled = false
[apps._default]
enabled = false
[features]
""" + '\n'.join(f'{name} = false' for name in reviewer.DISABLED) + '\n'
        (home / 'config.toml').write_text(config, encoding='utf-8')
        exe = self.base / 'fixture.exe'
        exe.write_bytes(b'fixture executable, never run')
        self.worker = SimpleNamespace(authorization=SimpleNamespace(id='developer-authorization'),
            profile=SimpleNamespace(root=self.source_root, baseline='a' * 40),
            operation_binding=lambda op: {'operation': 'fixture-operation'})
        template = {'schema': reviewer.VERSION, 'id': 'old-review', 'input_origin': 'operator-reviewed',
            'binding_identity': evidence_hash(self.worker.operation_binding(None)), 'evidence_refs': ['old-reference'],
            'package': str(old_packet), 'codex_home': str(home), 'executable': str(exe),
            'manifest_sha256': reviewer.sha((old_packet / 'manifest.json').read_bytes()),
            'config_sha256': reviewer.sha((home / 'config.toml').read_bytes()),
            'executable_sha256': reviewer.sha(exe.read_bytes())}
        self.setup = {'schema': 'hg-reviewer-run-preparation-v1', 'id': 'fresh-review',
            'input_origin': 'operator-reviewed', 'binding_identity': template['binding_identity'],
            'evidence_refs': ['operator:fixture-preparation-only'], 'run_directory': str(self.approved / 'run-one'),
            'packet_source': str(source), 'manifest_sha256': reviewer.sha((source / 'manifest.json').read_bytes()),
            'template_plan': template}
        def external(root, path):
            self.assertFalse(path == self.source_root or self.source_root in path.parents)
            return path
        guard = patch.object(reviewer, 'evidence_directory', side_effect=external)
        guard.start()
        self.addCleanup(guard.stop)

    def run_prepare(self):
        return reviewer.prepare_run(self.setup, self.worker, None, self.approved)

    def test_fresh_run_has_only_exact_packet_read_and_no_auth_copy(self):
        before = {p: p.read_bytes() for p in self.base.rglob('*') if p.is_file()}
        plan_path = self.run_prepare()
        plan = json.loads(plan_path.read_text())
        cfg = reviewer.check_config(plan)
        fs = cfg['permissions']['reviewer']['filesystem']
        self.assertEqual({key for key, value in fs.items() if value == 'read'}, {':minimal', plan['package']})
        self.assertEqual(fs[self.setup['template_plan']['package']], 'deny')
        self.assertEqual(fs[str(Path(plan['codex_home']) / 'auth.json')], 'deny')
        self.assertFalse((Path(plan['codex_home']) / 'auth.json').exists())
        self.assertEqual(cfg['permissions']['reviewer']['network'], {'enabled': False})
        self.assertEqual(reviewer.packet(plan)['manifest']['revision'], 'a' * 40)
        self.assertTrue(all(path.read_bytes() == raw for path, raw in before.items()))

    def test_reusing_prepared_or_partial_run_blocks_without_overwrite(self):
        path = self.run_prepare()
        before = {p: p.read_bytes() for p in path.parent.rglob('*') if p.is_file()}
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()
        self.assertTrue(all(p.read_bytes() == raw for p, raw in before.items()))
        self.setup['run_directory'] = str(self.approved / 'partial-run')
        Path(self.setup['run_directory']).mkdir()
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()

    def test_unapproved_external_output_blocks_before_writes(self):
        self.setup['run_directory'] = str(self.base / 'unapproved-run')
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def test_missing_relative_alias_wildcard_and_unc_paths_block(self):
        for value in (None, '', 'relative', str(self.approved / '..' / 'escape'),
                      str(self.approved / 'wild*'), str(self.approved / 'glob[1]'), r'\\server\share\run'):
            with self.subTest(value=value), self.assertRaises(reviewer.ReviewViolation):
                self.setup['run_directory'] = value
                self.run_prepare()

    def test_missing_packet_and_wrong_hash_leave_no_output(self):
        self.setup['packet_source'] = str(self.base / 'missing-packet')
        with self.assertRaises((ValueError, OSError)):
            self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())
        self.setup['packet_source'] = str(self.base / 'packet-input')
        self.setup['manifest_sha256'] = '0' * 64
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def test_stale_authorization_and_weakened_template_block(self):
        original = self.setup['binding_identity']
        self.setup['binding_identity'] = '0' * 64
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()
        self.setup['binding_identity'] = original
        template = self.setup['template_plan']
        path = Path(template['codex_home']) / 'config.toml'
        path.write_text(path.read_text().replace("approval_policy = 'never'", "approval_policy = 'on-request'"))
        template['config_sha256'] = reviewer.sha(path.read_bytes())
        with self.assertRaises(reviewer.ReviewViolation):
            self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def test_next_run_has_distinct_packet_home_and_pins(self):
        first = json.loads(self.run_prepare().read_text())
        self.setup['id'] = 'another-reviewed-authorization'
        self.setup['run_directory'] = str(self.approved / 'run-two')
        second = json.loads(self.run_prepare().read_text())
        self.assertNotEqual(first['package'], second['package'])
        self.assertNotEqual(first['codex_home'], second['codex_home'])
        self.assertNotEqual(first['config_sha256'], second['config_sha256'])
        reviewer.check_config(first)
        reviewer.check_config(second)

    def test_output_must_not_be_inside_input_packet(self):
        self.setup['packet_source'] = str(self.approved)
        with self.assertRaisesRegex(reviewer.ReviewViolation, 'overlaps input'):
            self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def test_linked_preparation_parent_blocks(self):
        approved = self.approved
        with patch.object(Path, 'is_symlink', new=lambda path: path == approved):
            with self.assertRaisesRegex(reviewer.ReviewViolation, 'Linked reviewer'):
                self.run_prepare()
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def cli_prepare(self, allowed=True, extra=()):
        from orchestrator.decisions import Decision, Status
        for name, value in (('setup', self.setup), ('profile', {}), ('authorization', {}),
                            ('request', {'name': 'fixture', 'argv': ['owned-edits', 'fixture.json'],
                                         'cwd': str(self.source_root), 'timeout': 20, 'category': 'owned-development'})):
            (self.base / (name + '.json')).write_text(json.dumps(value))
        self.worker.evaluate = Mock(return_value=Decision(Status.PASS if allowed else Status.BLOCK,
            ('G1', 'G2'), 'FIXTURE', 'Fixture gate decision', 'Stop', ('fixture:reviewed',)))
        args = ['--prepare-reviewer', str(self.base / 'setup.json'), '--artifacts', str(self.approved)]
        for name in ('profile', 'authorization', 'request'):
            args += ['--' + name, str(self.base / (name + '.json'))]
        with patch.object(managed.Profile, 'load', return_value=self.worker.profile), \
             patch.object(managed.Authorization, 'load', return_value=self.worker.authorization), \
             patch.object(managed, 'ManagedDevelopmentWorker', return_value=self.worker), \
             patch.object(managed, 'run_operation', side_effect=AssertionError('No dispatch')), \
             patch.object(managed.ExecutionBudget, 'load', side_effect=AssertionError('No execution budget')), \
             patch.object(reviewer, 'StdioReviewer', side_effect=AssertionError('No Reviewer')), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            code = managed.main(args + list(extra))
        return code, output.getvalue()

    def test_cli_prepares_and_validates_without_dispatch_or_authentication(self):
        code, text = self.cli_prepare()
        self.assertEqual(code, 0, text)
        report = json.loads(text)
        self.assertTrue(report['configuration_prepared'])
        self.assertFalse(report['dispatch'])
        self.assertFalse(report['authentication_prepared'])
        reviewer.check_config(json.loads(Path(report['review_plan']).read_text()))

    def test_cli_preserves_g1_g2_rejection_before_any_output(self):
        code, text = self.cli_prepare(allowed=False)
        self.assertEqual(code, 1, text)
        self.assertFalse(Path(self.setup['run_directory']).exists())

    def test_cli_does_not_mix_preparation_with_dispatch_or_inspect(self):
        for extra in (['--inspect'], ['--budget', 'unused.json'], ['--review-plan', 'unused.json'],
                      ['--retry-authorization', 'unused.json']):
            with self.subTest(extra=extra):
                code, text = self.cli_prepare(extra=extra)
                self.assertEqual(code, 1, text)
                self.assertFalse(Path(self.setup['run_directory']).exists())


class ReviewerEnvironmentTests(unittest.TestCase):
    plan = {'codex_home': 'fixture-home', 'package': 'fixture-packet', 'executable': 'fixture.exe'}

    def test_valid_host_drive_is_forwarded_with_existing_environment_filter(self):
        for key, drive in (('SystemDrive', 'D:'), ('SYSTEMDRIVE', 'z:'), ('systemdrive', 'C:')):
            with self.subTest(key=key, drive=drive):
                original_allowed = {'PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'USERPROFILE',
                    'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'PROGRAMFILES', 'PROGRAMFILES(X86)',
                    'PROGRAMDATA', 'PATHEXT'}
                inherited = {name: 'fixture-' + name for name in original_allowed}
                inherited.update({key: drive, 'CODEX_HOME': 'untrusted-home',
                    'OPENAI_API_KEY': 'fixture-secret', 'CODEX_API_KEY': 'fixture-secret',
                    'OPENAI_BASE_URL': 'fixture-provider', 'RUST_LOG': 'debug',
                    'LOG_FORMAT': 'json', 'UNRELATED_VARIABLE': 'excluded'})
                with patch.dict(reviewer.os.environ, inherited, clear=True), \
                     patch.object(reviewer.sys, 'platform', 'win32'), \
                     patch.object(reviewer.subprocess, 'Popen') as spawn, \
                     patch.object(reviewer.threading, 'Thread'):
                    reviewer.StdioReviewer(self.plan).__enter__()
                spawn.assert_called_once()
                self.assertEqual({name.upper(): value for name, value in spawn.call_args.kwargs['env'].items()},
                    {**{name: inherited[name] for name in original_allowed},
                     'SYSTEMDRIVE': drive, 'CODEX_HOME': self.plan['codex_home']})

    def assert_drive_rejected_before_spawn(self, environment):
        with patch.dict(reviewer.os.environ, environment, clear=True), \
             patch.object(reviewer.sys, 'platform', 'win32'), \
             patch.object(reviewer.subprocess, 'Popen') as spawn, \
             patch.object(reviewer.threading, 'Thread') as thread:
            adapter = reviewer.StdioReviewer(self.plan)
            with self.assertRaisesRegex(reviewer.ReviewViolation, 'valid host SystemDrive'):
                adapter.__enter__()
            spawn.assert_not_called()
            thread.assert_not_called()
            self.assertIsNone(adapter.process)

    def test_missing_systemdrive_fails_closed(self):
        self.assert_drive_rejected_before_spawn({'SYSTEMROOT': 'D:\\Windows'})

    def test_empty_systemdrive_fails_closed(self):
        self.assert_drive_rejected_before_spawn({'SystemDrive': ''})

    def test_invalid_systemdrive_fails_closed(self):
        for value in ('C', ':', 'CC:', 'C:\\', 'C:/', ' C:', 'C: ', 'C:\n',
                      '\u00c9:', '\\\\server\\share', 'fixture-secret'):
            with self.subTest(value=value):
                self.assert_drive_rejected_before_spawn({'SystemDrive': value})


class StderrEvidenceTests(unittest.TestCase):
    def drain(self, data):
        evidence = reviewer.StderrEvidence()
        evidence.consume(io.BytesIO(data))
        return evidence.snapshot()

    def test_known_unknown_secret_and_path_lines(self):
        known = self.drain(b'Not initialized\n{"message":"Already initialized"}\n')
        self.assertEqual(known['categories'], ['ALREADY_INITIALIZED', 'NOT_INITIALIZED'])
        self.assertTrue(known['drain_complete'])
        for raw in (b'Bearer fixture-secret\n', b'C:\\private\\auth.json\n',
                    b'{"message":"Not initialized","token":"fixture-secret"}\n', b'\xff\n'):
            with self.subTest(raw=raw):
                result = self.drain(raw)
                self.assertEqual(result['categories'], ['UNKNOWN'])
                self.assertNotIn('fixture-secret', canonical(result))
                self.assertNotIn('private', canonical(result))

    def test_oversized_unterminated_line_is_dropped_but_pipe_fully_drained(self):
        class LargeStream:
            def __init__(self):
                self.remaining, self.calls = 2048, 0
            def read(self, size):
                self.calls += 1
                if self.remaining:
                    self.remaining -= 1
                    return b'x' * size
                return b''
        stream = LargeStream()
        evidence = reviewer.StderrEvidence()
        evidence.consume(stream)
        self.assertEqual(stream.remaining, 0)
        self.assertEqual(stream.calls, 2049)
        self.assertTrue(evidence.snapshot()['truncated'])
        self.assertEqual(evidence.snapshot()['categories'], ['UNKNOWN'])
        self.assertFalse(any(isinstance(v, (bytes, bytearray)) for v in evidence.__dict__.values()))

    def test_known_line_after_oversized_line_is_still_consumed(self):
        result = self.drain(b'x' * 10000 + b'\nNot initialized\n')
        self.assertEqual(result['categories'], ['NOT_INITIALIZED', 'UNKNOWN'])
        self.assertTrue(result['truncated'])
        self.assertEqual(result['category'], 'UNKNOWN')

    def test_failed_reader_is_safe_and_receive_stops_instead_of_hanging(self):
        class Broken:
            def read(self, size):
                raise OSError('fixture-secret')
        evidence = reviewer.StderrEvidence()
        evidence.consume(Broken())
        self.assertTrue(evidence.snapshot()['read_failed'])
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.stderr_evidence, adapter.messages = evidence, queue.Queue()
        with self.assertRaises(reviewer.ReviewViolation):
            adapter.receive()
        self.assertNotIn('fixture-secret', canonical(evidence.snapshot()))

    def test_busy_diagnostic_lock_does_not_block_snapshot(self):
        evidence = reviewer.StderrEvidence()
        with evidence.lock:
            self.assertTrue(evidence.snapshot()['read_failed'])

    def test_fixture_process_pid_run_id_and_concurrent_stderr_drain(self):
        class Process:
            pid = 1234
            def __init__(self):
                self.stdin, self.stdout = io.BytesIO(), io.BytesIO()
                self.stderr = io.BytesIO(b'Not initialized\n' * 10000)
                self.killed = False
            def poll(self):
                return 0 if self.killed else None
            def kill(self):
                self.killed = True
            def wait(self, timeout):
                return 0
        proc = Process()
        with patch.dict(reviewer.os.environ, {'SystemDrive': 'D:'}, clear=True), \
             patch.object(reviewer.sys, 'platform', 'win32'), patch.object(reviewer.subprocess, 'Popen', return_value=proc) as spawn:
            adapter = reviewer.StdioReviewer({'codex_home': 'fixture-home', 'package': 'fixture-packet', 'executable': 'fixture.exe'})
            adapter.run_id = 'a' * 32
            with adapter:
                adapter.stderr_thread.join(timeout=2)
                self.assertFalse(adapter.stderr_thread.is_alive())
                self.assertEqual(spawn.call_args.kwargs['stderr'], subprocess.PIPE)
                self.assertNotIn('RUST_LOG', spawn.call_args.kwargs['env'])
                self.assertNotIn('LOG_FORMAT', spawn.call_args.kwargs['env'])
            result = adapter.diagnostic_snapshot()
            self.assertEqual(result['pid'], 1234)
            self.assertEqual(result['run_id'], 'a' * 32)
            self.assertEqual(result['stderr']['categories'], ['NOT_INITIALIZED'])
            self.assertTrue(proc.killed)

    def test_timeout_remains_g3_stop(self):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.stderr_evidence, adapter.messages = reviewer.StderrEvidence(), queue.Queue()
        with ExecutionBudget(.01).activate(), self.assertRaises(ExecutionFailure):
            adapter.receive()

    def test_timeout_still_terminates_fixture_process(self):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.stderr_evidence, adapter.messages = reviewer.StderrEvidence(), queue.Queue()
        adapter.stderr_thread = None
        adapter.process = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        adapter.process.poll.side_effect = [None, 0]
        try:
            with ExecutionBudget(.01).activate(), self.assertRaises(ExecutionFailure):
                adapter.receive()
        finally:
            adapter.__exit__(ExecutionFailure, ExecutionFailure('timeout'), None)
        adapter.process.kill.assert_called_once()
        adapter.process.wait.assert_called_once_with(timeout=5)

    def test_shutdown_still_kills_when_diagnostic_join_fails(self):
        class BrokenJoin:
            ident = 1
            def join(self, timeout):
                raise RuntimeError('fixture-secret')
        class Process:
            def __init__(self):
                self.stdin, self.stdout, self.stderr = io.BytesIO(), io.BytesIO(), io.BytesIO()
                self.killed = False
            def poll(self):
                return 0 if self.killed else None
            def kill(self):
                self.killed = True
            def wait(self, timeout):
                return 0
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.process, adapter.stderr_thread = Process(), BrokenJoin()
        adapter.__exit__(reviewer.ReviewViolation, reviewer.ReviewViolation('primary stop'), None)
        self.assertTrue(adapter.process.killed)

    def test_shutdown_never_closes_pipe_while_consumer_is_blocked(self):
        released, entered = threading.Event(), threading.Event()
        class RetainedPipe:
            closed = False
            def read(self, size):
                entered.set()
                released.wait(timeout=3)
                return b''
            def close(self):
                self.closed = True
        class Process:
            def __init__(self):
                self.stdin, self.stdout, self.stderr = io.BytesIO(), io.BytesIO(), RetainedPipe()
                self.killed = False
            def poll(self):
                return 0 if self.killed else None
            def kill(self):
                self.killed = True
            def wait(self, timeout):
                return 0
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.process, adapter.stderr_evidence = Process(), reviewer.StderrEvidence()
        adapter.stderr_thread = threading.Thread(target=adapter.stderr_evidence.consume,
                                                args=(adapter.process.stderr,), daemon=True)
        adapter.stderr_thread.start()
        self.assertTrue(entered.wait(timeout=1))
        try:
            adapter.__exit__(reviewer.ReviewViolation, reviewer.ReviewViolation('stop'), None)
            self.assertTrue(adapter.process.killed)
            self.assertFalse(adapter.process.stderr.closed)
        finally:
            released.set()
            adapter.stderr_thread.join(timeout=1)


class RpcDiagnosticTests(unittest.TestCase):
    def adapter(self, response):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.next_id, adapter.notifications = 0, []
        adapter.send = lambda message: None
        adapter.receive = lambda: response
        return adapter

    def test_rejection_preserves_code_and_public_message(self):
        adapter = self.adapter({'id': 1, 'error': {'code': -32602, 'message': 'Invalid params'}})
        with self.assertRaises(reviewer.ReviewerRpcFailure) as caught:
            adapter.rpc('thread/start', {})
        diag = caught.exception.diagnostic
        self.assertEqual(diag['code'], -32602)
        self.assertEqual(diag['method'], 'thread/start')
        self.assertEqual(diag['message'], 'Invalid params')
        self.assertFalse(diag['message_redacted'])

    def test_untrusted_message_and_error_data_are_not_retained(self):
        secret = 'sk-fixture-secret-NOT-A-REAL-CREDENTIAL'
        for message in ('Invalid params: Bearer ' + secret, secret,
                        'missing field `token`', 'Invalid params\n\x1b[31m' + secret):
            with self.subTest(message=message):
                adapter = self.adapter({'id': 1, 'error': {'code': -32602, 'message': message,
                                                          'data': {'access_token': secret}}})
                with self.assertRaises(reviewer.ReviewerRpcFailure) as caught:
                    adapter.rpc('thread/start', {})
                value = str(caught.exception) + canonical(caught.exception.diagnostic)
                self.assertNotIn(secret, value)
                self.assertNotIn('Bearer', value)
                self.assertNotIn('access_token', value)
                self.assertTrue(caught.exception.diagnostic['message_redacted'])

    def test_only_known_field_template_can_be_retained(self):
        error = reviewer.ReviewerRpcFailure('thread/start', {'code': -32602, 'message': 'missing field `cwd`'})
        self.assertEqual(error.diagnostic['message'], 'Missing field: cwd')

    def test_malformed_response_fails_closed_with_safe_diagnostic(self):
        for response in ([], None, {}, {'id': True, 'result': {}}, {'id': 1},
                         {'id': 1, 'result': None}, {'id': 2, 'result': {}},
                         {'id': 1, 'error': 'private fixture value'},
                         {'id': 1, 'error': {'code': 'private fixture value', 'message': {}}},
                         {'id': 1, 'result': {}, 'error': {'code': -32602, 'message': 'Invalid params'}}):
            with self.subTest(response=response):
                with self.assertRaises(reviewer.ReviewerRpcFailure) as caught:
                    self.adapter(response).rpc('thread/start', {})
                self.assertEqual(caught.exception.diagnostic['kind'], 'malformed_response')
                self.assertNotIn('private fixture value', canonical(caught.exception.diagnostic))

    def test_malformed_reader_sentinel_is_not_lost(self):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.messages, adapter.active_method = queue.Queue(), 'thread/start'
        adapter.messages.put(None)
        with self.assertRaises(reviewer.ReviewerRpcFailure) as caught:
            adapter.receive()
        self.assertEqual(caught.exception.diagnostic['method'], 'thread/start')

    def test_process_stdout_closed_is_distinct_from_malformed_response(self):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.messages = queue.Queue()
        adapter.messages.put(reviewer.REVIEWER_STDOUT_CLOSED)
        with self.assertRaisesRegex(reviewer.ReviewViolation, 'closed stdout'):
            adapter.receive()

    def test_documented_categories_are_exact_closed_patterns(self):
        cases = {'Not initialized': 'NOT_INITIALIZED', 'Already initialized': 'ALREADY_INITIALIZED',
                 'Server overloaded; retry later.': 'SERVER_OVERLOADED',
                 'thread/start requires experimentalApi capability': 'EXPERIMENTAL_API_REQUIRED',
                 'missing field `cwd`': 'MISSING_REQUIRED_FIELD'}
        for message, category in cases.items():
            with self.subTest(category=category):
                d = reviewer.ReviewerRpcFailure('thread/start', {'code': -32603, 'message': message}).diagnostic
                self.assertEqual(d['message_category'], category)
                self.assertFalse(d['message_redacted'])

    def test_unknown_secret_and_path_messages_remain_unknown(self):
        for message in ('Unexpected server failure', 'Invalid params: C:\\Users\\private\\auth.json',
                        'Not initialized token=fixture-secret', 'missing field `/home/private/auth.json`',
                        'private-descriptor requires experimentalApi capability',
                        'Server overloaded; retry later.\nBearer fixture-secret',
                        'Internal error: /private/credential', 'Invalid params\u202eprivate'):
            with self.subTest(message=message):
                d = reviewer.ReviewerRpcFailure('thread/start', {'code': -32603, 'message': message,
                    'data': {'token': 'fixture-secret'}}).diagnostic
                self.assertEqual(d['message_category'], 'UNKNOWN')
                self.assertEqual(d['message'], 'Server message withheld')
                self.assertTrue(d['message_redacted'])
                self.assertNotIn('fixture-secret', canonical(d))
                self.assertNotIn('private', canonical(d))

    def test_code_does_not_infer_message_category_or_root_cause(self):
        for code in (-32603, -32602, -32001):
            d = reviewer.ReviewerRpcFailure('thread/start', {'code': code, 'message': 'Unrecognized'}).diagnostic
            self.assertEqual(d['code'], code)
            self.assertEqual(d['message_category'], 'UNKNOWN')
        d = reviewer.ReviewerRpcFailure('thread/start', {'code': -32603, 'message': 'Invalid params'}).diagnostic
        self.assertEqual(d['code'], -32603)
        self.assertEqual(d['message_category'], 'INVALID_PARAMS')

    def test_category_recognition_never_starts_process_or_model(self):
        with patch.object(reviewer.subprocess, 'Popen') as spawn:
            adapter = self.adapter({'id': 1, 'error': {'code': -32603, 'message': 'Not initialized'}})
            with self.assertRaises(reviewer.ReviewerRpcFailure):
                adapter.rpc('thread/start', {})
            spawn.assert_not_called()


class ReviewerIntegrationTests(unittest.TestCase):
    git = acceptance_g4.G4Acceptance.git
    inputs = acceptance_g4.G4Acceptance.inputs
    invoke = acceptance_g4.G4Acceptance.invoke

    def setUp(self):
        acceptance_g4.G4Acceptance.setUp(self)
        self.args = self.inputs(diff=True)
        p = json.loads((self.base / 'profile.json').read_text())
        profile = Profile.load(p)
        auth = Authorization.load(json.loads((self.base / 'authorization.json').read_text()))
        op = json.loads((self.base / 'request.json').read_text())
        op['argv'] = tuple(op['argv'])
        worker = ManagedDevelopmentWorker('ManagedLocalDevelopment', profile, auth)
        self.binding = worker.operation_binding(Operation(**op))
        self.package, self.home = self.base / 'packet', self.base / 'reviewer-home'
        self.package.mkdir()
        self.home.mkdir()
        (self.package / 'source.txt').write_bytes(b'original\n')
        self.manifest = {'schema': reviewer.VERSION, 'revision': self.head,
                         'source_identity': auth.source_identity,
                         'files': [{'name': 'source.txt', 'sha256': reviewer.sha(b'original\n')}]}
        (self.package / 'manifest.json').write_text(canonical(self.manifest), encoding='utf-8')
        self.exe = self.base / 'fixture-codex.exe'
        self.exe.write_bytes(b'fixture executable, never run')
        features = '\n'.join(f'{name} = false' for name in reviewer.DISABLED)
        config = f'''web_search = 'disabled'
forced_login_method = 'chatgpt'
default_permissions = 'reviewer'
approval_policy = 'never'
[windows]
sandbox = 'mxc'
[permissions.reviewer]
extends = ':read-only'
[permissions.reviewer.filesystem]
':root' = 'deny'
':minimal' = 'read'
'{self.package}' = 'read'
'{self.home / 'auth.json'}' = 'deny'
[permissions.reviewer.network]
enabled = false
[plugins._default]
enabled = false
[apps._default]
enabled = false
[features]
{features}
'''
        (self.home / 'config.toml').write_text(config, encoding='utf-8')
        self.plan = {'schema': reviewer.VERSION, 'id': 'separate-review-authorization',
            'input_origin': 'operator-reviewed', 'binding_identity': evidence_hash(self.binding),
            'package': str(self.package), 'manifest_sha256': reviewer.sha((self.package / 'manifest.json').read_bytes()),
            'codex_home': str(self.home), 'config_sha256': reviewer.sha((self.home / 'config.toml').read_bytes()),
            'executable': str(self.exe), 'executable_sha256': reviewer.sha(self.exe.read_bytes()),
            'evidence_refs': ['operator:fixture-review-permission']}
        self.plan_path = self.base / 'review-plan.json'
        self.plan_path.write_text(json.dumps(self.plan))
        self.args += ['--review-plan', str(self.plan_path)]
        FakeReviewer.calls, FakeReviewer.fail, FakeReviewer.mutate = 0, False, None
        FakeReviewer.verdict = 'INCONCLUSIVE'

    def invoke_review(self):
        with patch.object(reviewer, 'StdioReviewer', FakeReviewer):
            return self.invoke(self.args)

    def certificate(self):
        return reviewer.sha((self.evidence / 'completion.json').read_bytes())

    def test_managed_inconclusive_blocks_without_completion(self):
        code, text = self.invoke_review()
        self.assertEqual(code, 1, text)
        self.assertEqual(FakeReviewer.calls, 1)
        record = next(e['result'] for e in Ledger.read(self.evidence / 'events.jsonl') if e['event'] == 'REVIEW_RESULT')
        self.assertEqual(record['result']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(record['runtime']['evidence_origin'], 'fixture')
        self.assertFalse((self.evidence / 'completion.json').exists())
        self.assertEqual(verify_human_acceptance(self.evidence)['status'], 'BLOCK')
        self.assertEqual((self.root / 'owned/source.txt').read_text(), 'original')

    def test_managed_developer_edit_then_review_uses_exact_post_state(self):
        self.args = self.inputs(diff=False) + ['--review-plan', str(self.plan_path)]
        profile = Profile.load(json.loads((self.base / 'profile.json').read_text()))
        auth = Authorization.load(json.loads((self.base / 'authorization.json').read_text()))
        op = json.loads((self.base / 'request.json').read_text())
        op['argv'] = tuple(op['argv'])
        worker = ManagedDevelopmentWorker('ManagedLocalDevelopment', profile, auth)
        self.binding = worker.operation_binding(Operation(**op))
        self.plan['binding_identity'] = evidence_hash(self.binding)
        target = self.root / 'owned/source.txt'
        target.write_text('reviewed')  # predict the already authorized fixture edit
        self.manifest['source_identity'] = source_identity(self.root)
        target.write_text('original')
        (self.package / 'source.txt').write_bytes(b'reviewed\n')
        self.manifest['files'][0]['sha256'] = reviewer.sha(b'reviewed\n')
        (self.package / 'manifest.json').write_text(canonical(self.manifest))
        self.plan['manifest_sha256'] = reviewer.sha((self.package / 'manifest.json').read_bytes())
        self.plan_path.write_text(json.dumps(self.plan))
        def quote_post_state(adapter, result):
            result['evidence_refs'][0]['quote'] = 'reviewed'
            return result
        FakeReviewer.mutate = quote_post_state
        code, text = self.invoke_review()
        self.assertEqual(code, 1, text)  # G4 succeeds; fixture-origin review cannot finish G5
        self.assertEqual(target.read_text(), 'reviewed')
        self.assertEqual(FakeReviewer.calls, 1)
        self.assertTrue(any(e['event'] == 'G4_REVALIDATION' for e in Ledger.read(self.evidence / 'events.jsonl')))
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_pass_does_not_accept_g6(self):
        FakeReviewer.verdict = 'PASS'
        code, text = self.invoke_review()
        self.assertEqual(code, 1, text)
        record = next(e['result'] for e in Ledger.read(self.evidence / 'events.jsonl')
                      if e['event'] == 'REVIEW_RESULT')
        self.assertEqual(record['result']['verdict'], 'PASS')
        self.assertEqual(record['runtime']['evidence_origin'], 'fixture')
        self.assertFalse((self.evidence / 'completion.json').exists())
        self.assertEqual(verify_human_acceptance(self.evidence)['status'], 'BLOCK')

    def test_fail_does_not_fix_or_retry(self):
        FakeReviewer.verdict = 'FAIL'
        code, text = self.invoke_review()
        self.assertEqual(code, 1, text)
        self.assertEqual(FakeReviewer.calls, 1)
        self.assertEqual((self.root / 'owned/source.txt').read_text(), 'original')
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_missing_permission_blocks_before_developer(self):
        self.plan.pop('input_origin')
        self.plan_path.write_text(json.dumps(self.plan))
        code, _ = self.invoke_review()
        self.assertEqual(code, 1)
        self.assertEqual(FakeReviewer.calls, 0)
        self.assertFalse(self.evidence.exists())

    def test_changed_profile_blocks(self):
        with (self.home / 'config.toml').open('a') as f:
            f.write('\n# changed')
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_missing_profile_blocks(self):
        (self.home / 'config.toml').unlink()  # fixture only
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_changed_evidence_hash_blocks_before_dispatch(self):
        (self.package / 'source.txt').write_text('different fixture bytes')
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_missing_reference_rejected(self):
        def mutate(adapter, result):
            result['evidence_refs'][0]['file'] = 'missing.txt'
            return result
        FakeReviewer.mutate = mutate
        self.assertEqual(self.invoke_review()[0], 1)

    def test_stale_dispatch_authorization_blocks(self):
        self.plan['binding_identity'] = '0' * 64
        self.plan_path.write_text(json.dumps(self.plan))
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_profile_cannot_grant_source_or_ledger_write_even_when_re_pinned(self):
        path = self.home / 'config.toml'
        text = path.read_text().replace("':root' = 'deny'", "':root' = 'write'")
        path.write_text(text)
        self.plan['config_sha256'] = reviewer.sha(path.read_bytes())
        self.plan_path.write_text(json.dumps(self.plan))
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_start_failure_has_no_retry_or_certificate(self):
        FakeReviewer.fail = True
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 1)
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_rpc_diagnostic_survives_g5_failure_without_secret_or_retry(self):
        secret = 'sk-fixture-secret-NOT-A-REAL-CREDENTIAL'
        def reject(adapter, result):
            raise reviewer.ReviewerRpcFailure('thread/start',
                {'code': -32602, 'message': 'Invalid params: Bearer ' + secret,
                 'data': {'token': secret}})
        FakeReviewer.mutate = reject
        code, text = self.invoke_review()
        self.assertEqual(code, 1)
        self.assertEqual(FakeReviewer.calls, 1)
        summary = json.loads((self.evidence / 'summary.json').read_text())
        self.assertEqual(summary['dispatch_decision']['reason_code'], 'EVIDENCE_INTEGRITY_FAILED')
        self.assertEqual(summary['dispatch_decision']['policy_ids'], ['G5'])
        self.assertEqual(summary['completion'], 'FAILED')
        self.assertEqual(summary['reviewer_diagnostic']['code'], -32602)
        self.assertEqual(summary['reviewer_diagnostic']['method'], 'thread/start')
        self.assertEqual(summary['reviewer_diagnostic']['message_category'], 'UNKNOWN')
        self.assertIn('reviewer_diagnostic', text)
        logs = text + (self.evidence / 'events.jsonl').read_text() + (self.evidence / 'summary.json').read_text()
        self.assertNotIn(secret, logs)
        self.assertNotIn('Bearer', logs)
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_process_metadata_survives_g5_failure_and_keeps_real_task_id(self):
        def reject(adapter, result):
            raise reviewer.ReviewerRpcFailure('thread/start', {'code': -32603, 'message': 'Unknown fixture'})
        FakeReviewer.mutate = reject
        def snapshot(adapter):
            evidence = reviewer.StderrEvidence()
            evidence.consume(io.BytesIO(b'Not initialized\n'))
            return {'pid': 1234, 'run_id': adapter.run_id, 'stderr': evidence.snapshot()}
        with patch.object(FakeReviewer, 'diagnostic_snapshot', snapshot, create=True):
            code, text = self.invoke_review()
        self.assertEqual(code, 1)
        self.assertEqual(FakeReviewer.calls, 1)
        summary = json.loads((self.evidence / 'summary.json').read_text())
        process = summary['reviewer_diagnostic']['process']
        self.assertEqual(process['pid'], 1234)
        self.assertEqual(process['run_id'], Ledger.read(self.evidence / 'events.jsonl')[0]['task_id'])
        self.assertEqual(process['stderr']['category'], 'NOT_INITIALIZED')
        self.assertEqual(summary['dispatch_decision']['reason_code'], 'EVIDENCE_INTEGRITY_FAILED')
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_broken_diagnostic_capture_cannot_replace_g5_block(self):
        FakeReviewer.fail = True
        def broken(adapter):
            raise RuntimeError('fixture-secret')
        with patch.object(FakeReviewer, 'diagnostic_snapshot', broken, create=True):
            code, text = self.invoke_review()
        self.assertEqual(code, 1)
        self.assertNotIn('fixture-secret', text)
        summary = json.loads((self.evidence / 'summary.json').read_text())
        self.assertEqual(summary['dispatch_decision']['policy_ids'], ['G5'])

    def test_invalid_json_shape_rejected(self):
        FakeReviewer.mutate = lambda self, result: 'not JSON'
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 1)

    def test_false_quote_rejected(self):
        def mutate(adapter, result):
            result['evidence_refs'][0]['quote'] = 'fabricated'
            return result
        FakeReviewer.mutate = mutate
        self.assertEqual(self.invoke_review()[0], 1)

    def test_wrong_task_rejected(self):
        FakeReviewer.mutate = lambda adapter, result: {**result, 'task_id': 'other-task'}
        self.assertEqual(self.invoke_review()[0], 1)

    def test_revision_and_hash_mutation_rejected(self):
        self.manifest['revision'] = '0' * 40
        (self.package / 'manifest.json').write_text(canonical(self.manifest))
        self.plan['manifest_sha256'] = reviewer.sha((self.package / 'manifest.json').read_bytes())
        self.plan_path.write_text(json.dumps(self.plan))
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertEqual(FakeReviewer.calls, 0)

    def test_source_change_during_review_blocks(self):
        def mutate(adapter, result):
            (self.root / 'owned/source.txt').write_text('unauthorized fixture change')
            return result
        FakeReviewer.mutate = mutate
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_ledger_change_during_review_blocks(self):
        def mutate(adapter, result):
            with (self.evidence / 'events.jsonl').open('a') as stream:
                stream.write('tamper\n')
            return result
        FakeReviewer.mutate = mutate
        self.assertEqual(self.invoke_review()[0], 1)
        self.assertFalse((self.evidence / 'completion.json').exists())

    def test_review_tamper_invalidates_g5(self):
        from tests.mandatory_review_fixture import SyntheticReviewer
        with patch.object(reviewer, 'StdioReviewer', SyntheticReviewer):
            self.assertEqual(self.invoke(self.args)[0], 0)
        anchor = self.certificate()
        summary = json.loads((self.evidence / 'summary.json').read_text())
        summary['review']['result']['verdict'] = 'FAIL'
        (self.evidence / 'summary.json').write_text(json.dumps(summary))
        self.assertEqual(Ledger.verify_managed(self.evidence, anchor)['status'], 'BLOCK')

    def test_external_inventory_blocks_before_turn(self):
        # Exercise the real adapter logic using a protocol fixture, not the managed fake.
        plan = self.plan
        class ProtocolFixture(reviewer.StdioReviewer):
            def __init__(self):
                self.plan = plan
                self.methods = []
            def send(self, message):
                pass
            def rpc(self, method, params):
                self.methods.append(method)
                if method == 'initialize':
                    return {}
                if method == 'config/read':
                    cfg = reviewer.check_config(plan)
                    cfg['sandbox_mode'] = None
                    return {'config': cfg}
                if method == 'account/read':
                    return {'account': {'type': 'chatgpt'}}
                return {'data': [{'name': 'unexpected'}], 'nextCursor': None}
        adapter = ProtocolFixture()
        with self.assertRaises(ValueError):
            adapter.review({}, {})
        self.assertNotIn('turn/start', adapter.methods)

    def test_actual_adapter_protocol_single_turn_and_scoped_inventory(self):
        plan = self.plan
        data = reviewer.packet(plan)
        request = {'schema_version': reviewer.VERSION, 'task_id': 'fixture-managed-task',
                   'binding_identity': evidence_hash(self.binding), 'package_sha256': evidence_hash(data), 'packet': data,
                   'execution_sha256': evidence_hash({})}
        response = FakeReviewer(plan).review(request, {})
        class ProtocolFixture(reviewer.StdioReviewer):
            def __init__(self):
                self.plan, self.methods, self.notifications = plan, [], []
                self.messages = iter([
                    {'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': canonical(response)}}},
                    {'method': 'turn/completed', 'params': {'turn': {'status': 'completed'}}}])
            def send(self, message):
                pass
            def receive(self):
                return next(self.messages)
            def rpc(self, method, params):
                self.methods.append((method, params))
                if method == 'initialize':
                    return {}
                if method == 'config/read':
                    cfg = reviewer.check_config(plan)
                    cfg['permissions']['reviewer']['description'] = None
                    cfg['permissions']['reviewer']['filesystem']['glob_scan_max_depth'] = None
                    cfg['permissions']['reviewer']['network']['proxy_url'] = None
                    return {'config': cfg}
                if method == 'account/read':
                    return {'account': {'type': 'chatgpt'}}
                if method == 'thread/start':
                    return {'thread': {'id': 'isolated-thread'}, 'activePermissionProfile':
                            {'id': 'reviewer', 'extends': ':read-only'}, 'modelProvider': 'openai',
                            'sandbox': {'type': 'readOnly', 'networkAccess': False}, 'approvalPolicy': 'never'}
                if method == 'turn/start':
                    return {'turn': {'id': 'single-turn'}}
                return {'data': [], 'nextCursor': None}
        adapter = ProtocolFixture()
        schema = json.loads(reviewer.SCHEMA_PATH.read_text())
        actual = adapter.review(request, schema)
        turn_params = next(params for method, params in adapter.methods if method == 'turn/start')
        self.assertIn('For PASS set uncertainties to [].', turn_params['input'][0]['text'])
        invalid = ProtocolFixture()
        invalid.messages = iter([
            {'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': '{'}}},
            {'method': 'turn/completed', 'params': {'turn': {'status': 'completed'}}}])
        with self.assertRaisesRegex(reviewer.ReviewViolation, 'response is invalid JSON'):
            invalid.review(request, schema)
        reviewer.validate_result(actual, data, request['task_id'], request['binding_identity'], request['execution_sha256'])
        self.assertEqual(sum(method == 'turn/start' for method, _ in adapter.methods), 1)
        for method in ('mcpServerStatus/list', 'app/list'):
            self.assertTrue(any(m == method and p.get('threadId') == 'isolated-thread' for m, p in adapter.methods))

    def test_connector_inventory_blocks_before_turn(self):
        plan = self.plan
        class ProtocolFixture(reviewer.StdioReviewer):
            def __init__(self):
                self.plan, self.methods = plan, []
            def send(self, message):
                pass
            def rpc(self, method, params):
                self.methods.append(method)
                if method == 'initialize':
                    return {}
                if method == 'config/read':
                    return {'config': reviewer.check_config(plan)}
                if method == 'account/read':
                    return {'account': {'type': 'chatgpt'}}
                return {'data': [] if method == 'mcpServerStatus/list' else [{'id': 'connector'}], 'nextCursor': None}
        adapter = ProtocolFixture()
        with self.assertRaises(ValueError):
            adapter.review({}, {})
        self.assertNotIn('turn/start', adapter.methods)

    def test_unsupported_tool_event_is_rejected(self):
        adapter = reviewer.StdioReviewer.__new__(reviewer.StdioReviewer)
        adapter.messages = queue.Queue()
        adapter.messages.put({'method': 'item/started', 'params': {'item': {'type': 'commandExecution'}}})
        with self.assertRaises(ValueError):
            adapter.receive()
