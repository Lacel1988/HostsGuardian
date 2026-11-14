"""On-demand Codex proposal and managed application for HostsGuardian."""
import argparse
import hashlib
from pathlib import Path
import subprocess

from . import managed
from .development import evidence_directory
from .governance import Profile, scoped_path, source_identity
from .ledger import canonical, strict_json

SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['edits'], 'properties': {
            'edits': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False,
                'required': ['path', 'before_sha256', 'content'], 'properties': {
                    'path': {'type': 'string'}, 'before_sha256': {'type': ['string', 'null']},
                    'content': {'type': 'string'}}}}}}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('propose', 'apply'))
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--stage', required=True, type=Path)
    parser.add_argument('--allow-worktree', action='append', default=[], type=Path)
    parser.add_argument('--task', type=Path)
    parser.add_argument('--codex', type=Path)
    for name in ('authorization', 'budget', 'review-plan', 'artifacts'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    def load(path):
        return strict_json(path.read_text(encoding='utf-8-sig'))
    profile = Profile.load(load(args.profile))
    root = Path(profile.root).resolve(strict=True)
    git = lambda *a: subprocess.check_output(
        ['git', '--no-optional-locks', *a], cwd=root, text=True, timeout=20).strip()
    primary = Path(r'@HG_PRIMARY_PARENT@/HostsGuardian').resolve(strict=True)
    common = Path(git('rev-parse', '--path-format=absolute', '--git-common-dir')).resolve()
    if (common != primary / '.git' or Path(git('rev-parse', '--show-toplevel')).resolve() != root
            or root not in {primary, *(p.resolve(strict=True) for p in args.allow_worktree)}):
        parser.error('Checkout is outside the approved HostsGuardian scope')
    stage = evidence_directory(root, args.stage)
    if primary.parent not in stage.parents:
        parser.error('Stage must remain in the HostsGuardian project directory')
    request = stage / 'request.json'
    edits_path = stage / 'edits.json'
    if args.phase == 'apply':
        if not all((args.authorization, args.budget, args.review_plan, args.artifacts)):
            parser.error('Apply requires reviewed authorization, budget, review plan and artifacts')
        artifacts = evidence_directory(root, args.artifacts)
        if primary.parent not in artifacts.parents:
            parser.error('Artifacts must remain in the HostsGuardian project directory')
        operation = load(request)
        if operation['argv'] != ['owned-edits', str(edits_path)] or Path(operation['cwd']).resolve() != root:
            parser.error('Unexpected staged operation')
        return managed.main([
            '--profile', str(args.profile), '--request', str(request),
            '--authorization', str(args.authorization), '--budget', str(args.budget),
            '--review-plan', str(args.review_plan), '--artifacts', str(artifacts),
        ])
    if args.task is None or args.codex is None:
        parser.error('Propose requires task JSON and the Codex executable')
    task = load(args.task)
    before = source_identity(root)
    sources = {}
    for target in task['targets']:
        raw = scoped_path(root, target).read_bytes()
        sources[target] = {'content': raw.decode('utf-8'), 'before_sha256': hashlib.sha256(raw).hexdigest()}
    stage.mkdir()
    schema = stage / 'schema.json'
    candidate = stage / 'proposal.json'
    schema.write_text(canonical(SCHEMA), encoding='utf-8')
    subprocess.run([
        str(args.codex.resolve(strict=True)), '--strict-config', '-a', 'never',
        'exec', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check',
        '--cd', str(stage), '--output-schema', str(schema), '--output-last-message', str(candidate), '-',
    ], cwd=stage, input=canonical({'task': task['prompt'], 'requirements': profile.requirements,
                                  'source': sources, 'instruction': 'Return edits only. Do not run tools.'}),
       encoding='utf-8', check=True, timeout=300)
    if candidate.stat().st_size > 1024 * 1024 or source_identity(root) != before:
        parser.error('Oversized proposal or source changed')
    edits = load(candidate)['edits']
    if not edits or any(e['path'] not in sources or
                        e['before_sha256'] != sources[e['path']]['before_sha256'] for e in edits):
        parser.error('Proposal does not match reviewed targets and original bytes')
    edits_path.write_text(canonical(edits), encoding='utf-8')
    request.write_text(canonical({'name': task['id'], 'argv': ['owned-edits', str(edits_path)],
                                  'cwd': str(root), 'timeout': 60, 'category': 'owned-development'}),
                       encoding='utf-8')
    return managed.main(['--inspect', '--profile', str(args.profile), '--request', str(request)])


if __name__ == '__main__':
    raise SystemExit(main())
