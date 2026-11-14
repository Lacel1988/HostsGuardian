"""SYNTHETIC protocol-shaped live receipt, never a live Reviewer/model proof.

Used only in temporary G4/G5/G6 fixtures. The positive policy test must simulate
the shape of genuine origin metadata; literal evidence_origin=fixture is denied.
No App Server is launched, no historical evidence is modified.
"""
from contextlib import contextmanager
import json
import uuid
from pathlib import Path
from unittest.mock import patch

from orchestrator import reviewer
from orchestrator.governance import Authorization, ManagedDevelopmentWorker, Profile, source_identity
from orchestrator.ledger import canonical, evidence_hash, WORKFLOW_POLICY
from orchestrator.model import Operation
from orchestrator.development import prepare_edits


def synthetic_pass_findings(ref):
    """Exercise the PASS protocol using a reference to synthetic test data."""
    return [
        {'id': criterion, 'classification': 'fact', 'severity': 'info',
         'description': f'PASS: Synthetic fixture judgment for {criterion}.',
         'evidence_refs': [dict(ref)]}
        for criterion in ('requirements', 'necessity', 'complexity', 'reuse')
    ]


class SyntheticReviewer:
    evidence_origin = 'live'  # simulated record field, NOT real execution evidence

    def __init__(self, plan):
        self.plan = plan

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def review(self, request, schema):
        self.request = request
        result = {k: request[k] for k in ('schema_version', 'task_id', 'binding_identity',
                                         'package_sha256', 'execution_sha256')}
        packet = request['packet']
        ref = {'file': 'manifest.json', 'revision': packet['manifest']['revision'],
               'sha256': packet['hashes']['manifest.json'], 'line': 1,
               'quote': reviewer.VERSION}
        result.update(verdict='PASS', findings=synthetic_pass_findings(ref), uncertainties=[],
                      recommended_action='NONE', evidence_refs=[ref])
        return result

    def independence_receipt(self, request, result):
        return {'schema': 'hg-reviewer-independence-v1', 'workflow_policy': WORKFLOW_POLICY,
                'task_id': self.run_id, 'binding_identity': request['binding_identity'],
                'package_sha256': request['package_sha256'], 'execution_sha256': request['execution_sha256'],
                'result_sha256': evidence_hash(result), 'config_sha256': self.plan['config_sha256'],
                'executable_sha256': self.plan['executable_sha256'], 'developer_pid': 111,
                'reviewer_pid': 222, 'thread_id': 'synthetic-thread', 'turn_id': 'synthetic-turn'}


@contextmanager
def synthetic_review(fixture, args):
    if '--review-plan' in args or '--inspect' in args:
        yield args
        return
    assert fixture.base.name.startswith('hg-g4-acceptance-'), 'Temporary fixture only'
    def load(flag):
        return json.loads(Path(args[args.index(flag) + 1]).read_text())
    profile = Profile.load(load('--profile'))
    auth = Authorization.load(load('--authorization'))
    value = load('--request'); value['argv'] = tuple(value['argv']); op = Operation(**value)
    worker = ManagedDevelopmentWorker('ManagedLocalDevelopment', profile, auth)
    packet = fixture.base / ('synthetic-review-' + uuid.uuid4().hex)
    home = fixture.base / ('synthetic-home-' + uuid.uuid4().hex)
    packet.mkdir(); home.mkdir()
    original = {}
    try:
        if op.argv[0] == 'owned-edits':
            for path, data in prepare_edits(fixture.root, json.loads(Path(op.argv[1]).read_text())):
                original[path] = path.read_bytes() if path.exists() else None
                path.write_bytes(data)
        post = source_identity(fixture.root)
    finally:
        for path, data in original.items():
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
    (packet / 'source.txt').write_bytes(b'synthetic evidence\n')
    manifest = {'schema': reviewer.VERSION, 'revision': profile.baseline, 'source_identity': post,
                'files': [{'name': 'source.txt', 'sha256': reviewer.sha(b'synthetic evidence\n')}]}
    (packet / 'manifest.json').write_bytes(canonical(manifest).encode())
    executable = home / 'synthetic-codex.exe'; executable.write_bytes(b'not executable, never launched')
    features = '\n'.join(k + ' = false' for k in reviewer.DISABLED)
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
'{packet}' = 'read'
'{home / 'auth.json'}' = 'deny'
[permissions.reviewer.network]
enabled = false
[plugins._default]
enabled = false
[apps._default]
enabled = false
[features]
{features}
'''
    (home / 'config.toml').write_bytes(config.encode())
    plan = {'schema': reviewer.VERSION, 'id': 'synthetic-review-' + uuid.uuid4().hex,
            'input_origin': 'operator-reviewed', 'binding_identity': evidence_hash(worker.operation_binding(op)),
            'package': str(packet), 'manifest_sha256': reviewer.sha((packet / 'manifest.json').read_bytes()),
            'codex_home': str(home), 'config_sha256': reviewer.sha((home / 'config.toml').read_bytes()),
            'executable': str(executable), 'executable_sha256': reviewer.sha(executable.read_bytes()),
            'evidence_refs': ['test:synthetic-approval-not-real-operator']}
    path = home / 'plan.json'; path.write_bytes(canonical(plan).encode())
    with patch.object(reviewer, 'StdioReviewer', SyntheticReviewer):
        yield [*args, '--review-plan', str(path)]
