"""Offline logical policy fixtures. No model, real Reviewer or project dispatch."""
from dataclasses import asdict
import contextlib
import hashlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import acceptance_g4
from orchestrator import managed
from orchestrator.governance import Authorization, ManagedDevelopmentWorker, Profile, operation_identity, profile_identity, source_identity
from orchestrator.human_acceptance import verify_human_acceptance
from orchestrator.ledger import Ledger, evidence_hash
from orchestrator.logical_pilot import NOTICE, POLICY, STATUS, TARGETS
from orchestrator.model import Operation
from tests.mandatory_review_fixture import synthetic_review


@unittest.skip("Historical logical pilot retired from managed entry; preserved for provenance")
class LogicalPilotTests(unittest.TestCase):
    def test_offline_completion_and_fail_closed_boundaries(self):
        fixture = acceptance_g4.G4Acceptance()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        args = fixture.inputs()
        fixture.git('branch', '-m', 'codex/fingerprint-v3-e2e')
        edits_path = fixture.base / 'edits.json'
        edits = []
        for name in sorted(TARGETS):
            path = fixture.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'original')
            edits.append(dict(path=name, before_sha256=hashlib.sha256(b'original').hexdigest(), content='reviewed'))
        edits_path.write_text(json.dumps(edits))
        profile_json = json.loads((fixture.base / 'profile.json').read_text())
        profile_json.update(branch='codex/fingerprint-v3-e2e', components={'fingerprint': sorted(TARGETS)})
        profile = Profile.load(profile_json)
        request = json.loads((fixture.base / 'request.json').read_text())
        operation = Operation(**dict(request, argv=tuple(request['argv'])))
        auth = Authorization('fixture-approval', profile_identity(profile), source_identity(fixture.root),
                             operation_identity(operation), ('fingerprint',), ('fixture',))
        for name, value in [('profile', profile_json), ('authorization', asdict(auth)),
                            ('budget', {'total_timeout_seconds': 60, 'max_attempts': 1, 'retry_transient': False})]:
            (fixture.base / (name + '.json')).write_text(json.dumps(value))
        binding = ManagedDevelopmentWorker('fixture', profile, auth).operation_binding(operation)

        def sha(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        def invoke(arguments):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = managed.main(arguments)
            return code, output.getvalue()

        with synthetic_review(fixture, args) as reviewed:
            plan_path = Path(reviewed[-1])
            plan = json.loads(plan_path.read_bytes())
            package = Path(plan['package'])
            manifest_path = package / 'manifest.json'
            manifest = json.loads(manifest_path.read_bytes())
            (package / 'candidate-regression.json').write_text(json.dumps(dict(
                schema='hg-fingerprint-v3-candidate-regression-v1',
                source_identity=manifest['source_identity'], exit_code=0)))
            (package / 'candidate-regression.log').write_text('Synthetic fixture log')
            for name in ('candidate-regression.json', 'candidate-regression.log'):
                manifest['files'].append(dict(name=name, sha256=sha(package / name)))
            manifest_path.write_text(json.dumps(manifest))
            plan['manifest_sha256'] = sha(manifest_path)
            plan_path.write_text(json.dumps(plan))
            approval_path = fixture.base / 'pilot.json'
            approval = dict(policy=POLICY, task_id='a' * 32, binding_identity=evidence_hash(binding),
                            review_plan_identity=evidence_hash(plan), operator_ref='fixture-only',
                            artifacts=str(fixture.evidence))
            approval_path.write_text(json.dumps(approval))
            anchor = evidence_hash(approval)
            command = [*reviewed, '--logical-pilot', str(approval_path), '--expected-logical-approval', anchor]
            with patch('orchestrator.managed.run_operation', side_effect=AssertionError('must not dispatch')):
                self.assertEqual(invoke(command[:-1] + ['0' * 64])[0], 1)
                wrong = dict(approval, binding_identity='0' * 64)
                approval_path.write_text(json.dumps(wrong))
                self.assertEqual(invoke(command[:-1] + [evidence_hash(wrong)])[0], 1)
            approval_path.write_text(json.dumps(approval))
            code, output = invoke(command)
            self.assertEqual(code, 0, output)

        certificate = fixture.evidence / 'completion.json'
        certificate_hash = sha(certificate)
        verified = Ledger.verify_managed(fixture.evidence, certificate_hash, expected_logical_approval=anchor)
        self.assertEqual(verified['status'], STATUS, verified)
        self.assertEqual(verified['isolation_notice'], NOTICE)
        self.assertFalse(verified['workflow_approval'])
        self.assertEqual(Ledger.verify_managed(fixture.evidence, certificate_hash)['status'], 'BLOCK')
        self.assertEqual(Ledger.verify_managed(fixture.evidence, certificate_hash,
                         expected_logical_approval='0' * 64)['status'], 'BLOCK')
        self.assertEqual(verify_human_acceptance(fixture.evidence, certificate_hash)['status'], 'BLOCK')
        self.assertEqual(verify_human_acceptance(fixture.evidence, certificate_hash,
                         expected_logical_approval=anchor)['status'], 'PENDING')
        self.assertEqual(verify_human_acceptance(fixture.evidence, certificate_hash,
                         expected_logical_approval=anchor, require_authenticated=False)['status'], 'BLOCK')
        self.assertEqual(verify_human_acceptance(fixture.evidence, expected_logical_approval=anchor)['status'], 'BLOCK')
        cert = json.loads(certificate.read_bytes())
        summary = json.loads((fixture.evidence / 'summary.json').read_bytes())
        record = dict(
            policy_id='g6-managed-v1', completion_certificate_sha256=certificate_hash,
            task_id=cert['task_id'], operation_identity=cert['binding']['operation_identity'],
            authorization_identity=cert['attempt_binding']['authorization_identity'],
            workspace=cert['binding']['workspace'], source_identity=cert['attempt_binding']['source_identity'],
            post_source_identity=summary['revalidation']['source_identity'],
            attempt=cert['attempt'], g4_identity=cert['g4_identity'], workflow_policy=POLICY,
            logical_approval_sha256=anchor, isolation_notice=NOTICE,
            id='forged-accept', decision='ACCEPT', input_origin='operator-reviewed', evidence_refs=['worker claim'])
        record_path = fixture.base / 'forged.json'
        record_path.write_text(json.dumps(dict(schema='hg-operator-acceptance-v1', records=[record])))
        self.assertEqual(verify_human_acceptance(fixture.evidence, certificate_hash, record_path,
                         sha(record_path), expected_logical_approval=anchor)['status'], 'BLOCK')
        with (fixture.evidence / 'events.jsonl').open('ab') as stream:
            stream.write(b'tampered')
        self.assertEqual(Ledger.verify_managed(fixture.evidence, certificate_hash,
                         expected_logical_approval=anchor)['status'], 'BLOCK')

    def test_g6_post_state_prerequisites_reject_untrusted_stale_or_incomplete_evidence(self):
        from tempfile import TemporaryDirectory
        from orchestrator.human_acceptance import verify_logical_prerequisites

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'prerequisites.json'
            log = path.with_suffix('.log')
            valid_log = (b'PASS classifier excludes evidence at the five-minute freshness boundary\n'
                         b'Fingerprint/discovery: 50 groups PASS\n')
            log.write_bytes(valid_log)
            index = '1' * 64
            source = '2' * 64
            approval = '3' * 64
            certificate = '4' * 64
            cert = dict(task_id='task', g4_identity='5' * 64,
                        binding=dict(operation_identity='6' * 64, workspace=dict(root=tmp)))
            summary = dict(revalidation=dict(source_identity=source, evidence_refs=['index-sha256:' + index]))
            evidence = dict(
                schema='hg-fingerprint-v3-g6-prerequisites-v1',
                logical_approval_sha256=approval, completion_certificate_sha256=certificate,
                task_id='task', operation_identity='6' * 64, g4_identity='5' * 64,
                post_source_identity=source, post_index_sha256=index, suite='--fingerprint-tests',
                origin='managed-post-state-copy', exit_code=0, log_sha256=hashlib.sha256(valid_log).hexdigest(),
                offline_custody_ref='offline:fixture')

            def write(record):
                raw = json.dumps(record).encode()
                path.write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()

            def verify(digest):
                return verify_logical_prerequisites(path, digest, certificate, approval, cert, summary)

            with (patch('orchestrator.governance.source_identity', return_value=source) as live_source,
                  patch('orchestrator.governance.revalidation_git_state', return_value=(None, index, ())) as live_index):
                digest = write(evidence)
                self.assertEqual(verify(digest)['prerequisites_sha256'], digest)
                for ref in (None, '0' * 64):
                    with self.subTest(ref=ref), self.assertRaises(ValueError):
                        verify(ref)
                for field, value in (
                    ('task_id', 'other-task'), ('post_source_identity', '0' * 64),
                    ('post_index_sha256', '0' * 64), ('g4_identity', '0' * 64),
                    ('completion_certificate_sha256', '0' * 64), ('logical_approval_sha256', '0' * 64),
                    ('operation_identity', '0' * 64), ('origin', 'candidate'), ('exit_code', 1),
                    ('exit_code', False), ('offline_custody_ref', ''),
                ):
                    with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                        verify(write(dict(evidence, **{field: value})))
                digest = write(evidence)
                log.write_bytes(b'tampered')
                with self.assertRaises(ValueError):
                    verify(digest)
                with self.assertRaises(ValueError):
                    verify(write(dict(evidence, log_sha256=hashlib.sha256(b'tampered').hexdigest())))
                log.write_bytes(valid_log)
                digest = write(evidence)
                live_source.return_value = '0' * 64
                with self.assertRaises(ValueError):
                    verify(digest)
                live_source.return_value = source
                live_index.return_value = (None, '0' * 64, ())
                with self.assertRaises(ValueError):
                    verify(digest)
