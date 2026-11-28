"""G6 verification and separate native Windows human-decision input.

Never dispatches a worker or reopens a G3 budget. The protected receipt model
trusts the native Operator process and the OS ACLs, not an arbitrary text label.
"""
import hashlib
import json
import uuid
from pathlib import Path

from .ledger import Ledger, read_evidence, require, strict_json


POLICY = 'g6-managed-v1'
OPERATOR_RECORDS = Path(r'C:\ProgramData\HostsGuardianGovernancePilot\g6')


def human_requirement(binding, reviewed=False):
    argv = binding['operation']['argv']
    if tuple(argv) == ('git', '--no-optional-locks', 'diff', '--check'):
        required = True  # mandatory workflow policy has no review-free diff-check exception
    elif len(argv) == 2 and argv[0] == 'owned-edits':
        required = True
    else:
        raise ValueError('Unsupported managed human-acceptance scope')
    return {'policy_id': POLICY, 'required': required,
            'status': 'PENDING' if required else 'PASS',
            'decision': 'PENDING' if required else 'NOT_REQUIRED',
            'technical_completion_is_human_acceptance': False}


def verify_human_acceptance(directory, expected_certificate=None, record_path=None, expected_record=None,
                            require_authenticated=True):
    """Only inspect. A new G3 budget is neither created nor activated here."""
    try:
        technical = Ledger.verify_managed(directory, expected_certificate=expected_certificate)
        require(technical['status'] == 'PASS', 'Verified G5 technical completion reference required')
        root = Path(directory).resolve()
        cert_raw = read_evidence(root / 'completion.json')
        require(hashlib.sha256(cert_raw).hexdigest() == expected_certificate, 'Completion changed during inspection')
        cert = strict_json(cert_raw.decode('utf-8'))
        summary_raw = read_evidence(root / 'summary.json')
        require(hashlib.sha256(summary_raw).hexdigest() == cert['summary_sha256'], 'Summary changed during inspection')
        summary = strict_json(summary_raw.decode('utf-8'))
        requirement = human_requirement(cert['binding'], reviewed='review_identity' in cert)
        base = {**requirement, 'technical_status': 'PASS', 'certificate_sha256': expected_certificate,
                'human_identity_authentication': 'NOT_PROVIDED', 'g3_budget_reopened': False}
        if not requirement['required']:
            require(record_path is None and expected_record is None, 'No human decision input needed for diff-check')
            return base
        if record_path is None:
            require(expected_record is None, 'Acceptance reference without a record')
            return {**base, 'reason': 'Technical completion preserved; separate human decision pending.'}
        require(isinstance(expected_record, str) and len(expected_record) == 64,
                'Separately reviewed operator record digest required; worker text is not approval')
        path = Path(record_path)
        raw = read_evidence(path)
        actual = path.resolve()
        workspace = Path(cert['binding']['workspace']['root']).resolve()
        require(all(actual != protected and protected not in actual.parents for protected in (workspace, root)) and
                not any(part.casefold() == '.git' for part in actual.parts) and path.stat().st_nlink == 1,
                'Operator decision must be separate from source, worker evidence and Git metadata')
        require(hashlib.sha256(raw).hexdigest() == expected_record, 'Operator record reference mismatch')
        packet = strict_json(raw.decode('utf-8'))
        require(type(packet) is dict and set(packet) == {'schema', 'records'} and
                packet['schema'] == 'hg-operator-acceptance-v1' and type(packet['records']) is list and
                len(packet['records']) == 1, 'Missing, repeated or conflicting operator decisions')
        record = packet['records'][0]
        expected = {'policy_id': POLICY, 'completion_certificate_sha256': expected_certificate,
                    'task_id': cert['task_id'], 'operation_identity': cert['binding']['operation_identity'],
                    'authorization_identity': cert['attempt_binding']['authorization_identity'],
                    'workspace': cert['binding']['workspace'],
                    'source_identity': cert['attempt_binding']['source_identity'],
                    'post_source_identity': summary['revalidation']['source_identity'],
                    'attempt': cert['attempt'], 'g4_identity': cert['g4_identity']}
        require(type(record) is dict and set(record) == set(expected) | {'id', 'decision', 'input_origin', 'evidence_refs'},
                'Malformed post-execution operator decision')
        require(all(record[k] == value for k, value in expected.items()) and
                type(record['attempt']) is int, 'Acceptance is for another execution/result/certificate')
        require(record['input_origin'] == 'operator-reviewed' and
                isinstance(record['id'], str) and bool(record['id'].strip()) and
                not any(ord(c) < 32 or ord(c) == 127 for c in record['id']) and
                record['id'] != cert['attempt_binding']['authorization']['id'] and
                type(record['evidence_refs']) is list and bool(record['evidence_refs']) and
                all(isinstance(r, str) and r.strip() for r in record['evidence_refs']),
                'Separate reviewed operator identity/reference required')
        require(record['decision'] in {'ACCEPT', 'REJECT', 'PENDING'}, 'Unknown human decision')
        status = {'ACCEPT': 'PASS', 'REJECT': 'BLOCK', 'PENDING': 'PENDING'}[record['decision']]
        authentication = 'NOT_PROVIDED'
        if require_authenticated:
            from .windows_operator import operator_owned, LEGACY_READERS, OPERATOR_SID
            require(actual.parent == OPERATOR_RECORDS.resolve(strict=True), 'Protected G6 namespace required')
            operator_owned(OPERATOR_RECORDS.parent, readers=LEGACY_READERS)
            for protected in (OPERATOR_RECORDS, actual):
                operator_owned(protected)
            receipt_path = actual.with_suffix('.authentication.json')
            operator_owned(receipt_path)
            receipt = strict_json(read_evidence(receipt_path).decode('utf-8'))
            require(receipt == {'schema': 'hg-windows-operator-auth-v1',
                               'operator_sid': OPERATOR_SID,
                               'method': 'windows-secure-desktop-logon',
                               'record_sha256': expected_record,
                               'completion_certificate_sha256': expected_certificate},
                    'Missing or misbound protected Windows authentication receipt')
            from .governance import source_identity
            require(source_identity(workspace) == summary['revalidation']['source_identity'],
                    'Source changed after G4/G5; human acceptance is stale')
            authentication = 'WINDOWS_PROTECTED_OPERATOR_RECEIPT'
        return {**base, 'status': status, 'decision': record['decision'], 'decision_id': record['id'],
                'acceptance_record_sha256': expected_record,
                'human_identity_authentication': authentication,
                'reason': 'Separately reviewed decision binding verified; no dispatch or source/evidence modification.'}
    except Exception as exc:
        return {'status': 'BLOCK', 'decision': 'INVALID', 'policy_id': POLICY,
                'reason': 'Human acceptance verification failed (' + type(exc).__name__ + ').',
                'g3_budget_reopened': False, 'human_identity_authentication': 'NOT_PROVIDED'}


def issue_interactive_acceptance(directory, expected_certificate, decision, *, task_pin=None, recheck_task=None):
    """One explicit native Windows authentication for this exact G6 decision.

    A normal model/worker cannot issue: its SID and protected-directory access
    fail before prompting. No password, approval text or issuer CLI flag is an
    authentication substitute. Local administrators remain trusted operators.
    """
    from .windows_operator import (Credential, require_operator, operator_owned, LEGACY_READERS, OPERATOR_SID,
                                assert_no_operator_agents, write_sealed_file)
    require_operator()
    assert_no_operator_agents()
    require(decision in {'ACCEPT', 'REJECT'}, 'An explicit ACCEPT or REJECT is required')
    operator_owned(OPERATOR_RECORDS.parent, readers=LEGACY_READERS)
    operator_owned(OPERATOR_RECORDS)
    technical = Ledger.verify_managed(directory, expected_certificate=expected_certificate)
    require(technical['status'] == 'PASS', 'Anchored independent G5 PASS required before human decision')
    root = Path(directory).resolve(strict=True)
    cert = strict_json(read_evidence(root / 'completion.json').decode('utf-8'))
    summary_raw = read_evidence(root / 'summary.json')
    require(hashlib.sha256(summary_raw).hexdigest() == cert['summary_sha256'], 'G5 summary changed')
    summary = strict_json(summary_raw.decode('utf-8'))
    from .governance import source_identity
    require(source_identity(cert['binding']['workspace']['root']) == summary['revalidation']['source_identity'],
            'Source changed after G4/G5; human acceptance is stale')
    purpose = ('G6 ' + decision + '\nTask: ' + cert['task_id'] + '\nCertificate SHA256: ' +
               expected_certificate + '\nAuthorize only this result. No merge or deployment authority.')
    if task_pin is not None:
        require(recheck_task is not None, 'Task decision requires verification of the ordered evidence')
        recheck_task()
        purpose += '\nDevelopment task receipt SHA256: ' + task_pin
    with Credential(purpose):
        # Recheck after the potentially long human interaction.
        require(Ledger.verify_managed(directory, expected_certificate=expected_certificate)['status'] == 'PASS',
                'G5 changed while awaiting the human decision')
        require(source_identity(cert['binding']['workspace']['root']) == summary['revalidation']['source_identity'],
                'Source changed while awaiting the human decision')
        if task_pin is not None:
            recheck_task()
        name = uuid.uuid4().hex
        record = {'policy_id': POLICY, 'completion_certificate_sha256': expected_certificate,
                  'task_id': cert['task_id'], 'operation_identity': cert['binding']['operation_identity'],
                  'authorization_identity': cert['attempt_binding']['authorization_identity'],
                  'workspace': cert['binding']['workspace'],
                  'source_identity': cert['attempt_binding']['source_identity'],
                  'post_source_identity': summary['revalidation']['source_identity'],
                  'attempt': cert['attempt'], 'g4_identity': cert['g4_identity'],
                  'id': 'windows-human-' + name, 'decision': decision,
                  'input_origin': 'operator-reviewed', 'evidence_refs': ['windows-secure-desktop:' + name]}
        if task_pin is not None:
            record['evidence_refs'].append('development-task-sha256:' + task_pin)
        raw = json.dumps({'schema': 'hg-operator-acceptance-v1', 'records': [record]},
                         sort_keys=True, ensure_ascii=True).encode('utf-8')
        digest = hashlib.sha256(raw).hexdigest()
        path = OPERATOR_RECORDS / (name + '.json')
        receipt = {'schema': 'hg-windows-operator-auth-v1', 'operator_sid': OPERATOR_SID,
                   'method': 'windows-secure-desktop-logon', 'record_sha256': digest,
                   'completion_certificate_sha256': expected_certificate}
        for target, content in ((path, raw), (path.with_suffix('.authentication.json'),
                                            json.dumps(receipt, sort_keys=True).encode('utf-8'))):
            require(not target.exists(), 'G6 record collision')
            write_sealed_file(target, content)
        report = verify_human_acceptance(directory, expected_certificate, path, digest, require_authenticated=True)
        require(report['decision'] == decision, 'New human decision did not verify')
        return {**report, 'record_path': str(path)}
