"""Explicit, separately anchored Fingerprinting V3 logical review policy."""
import re
from pathlib import Path

from .ledger import WORKFLOW_POLICY, evidence_hash, require, strict_json

POLICY = 'hg-fingerprint-v3-logical-review-v1'
SCHEMA = 'hg-fingerprint-v3-logical-completion-v1'
STATUS = 'G5 LOGICAL REVIEW SATISFIED'
NOTICE = 'OS WRITE ISOLATION: NOT ENFORCED'
TARGETS = {
    'rc2/source/HostsGuardian.Core/Services/DeviceClassifier.cs',
    'rc2/source/HostsGuardian.RegressionTests/HybridFingerprintTests.cs',
}


def validate_approval(approval, anchor, binding, task_id):
    require(type(approval) is dict and set(approval) == {
        'policy', 'task_id', 'binding_identity', 'review_plan_identity', 'operator_ref', 'artifacts',
    }, 'Explicit logical pilot authorization required')
    require(anchor == evidence_hash(approval) and approval['policy'] == POLICY and
            approval['task_id'] == task_id and re.fullmatch(r'[0-9a-f]{32}', task_id) and
            approval['binding_identity'] == evidence_hash(binding) and
            binding['workspace']['branch'] == 'codex/fingerprint-v3-e2e' and
            binding['operation']['argv'][0] == 'owned-edits' and
            isinstance(approval['operator_ref'], str) and approval['operator_ref'].strip(),
            'Logical pilot approval is misbound')


def validate_inputs(approval, anchor, binding, review_plan, edits, artifacts):
    validate_approval(approval, anchor, binding, approval['task_id'])
    require(artifacts is not None and str(Path(artifacts).resolve()) == approval['artifacts'],
            'Logical pilot evidence directory differs from approval')
    paths = [entry['path'] for entry in edits]
    require(len(paths) == len(TARGETS) and set(paths) == TARGETS and
            evidence_hash(review_plan) == approval['review_plan_identity'],
            'Logical pilot targets or Reviewer plan differ from approval')


def validate_review(record, binding, g4, task_id, command, approval, anchor):
    from .reviewer import validate_record
    validate_approval(approval, anchor, binding, task_id)
    require(record['isolation_notice'] == NOTICE and
            evidence_hash(record['authorization']) == approval['review_plan_identity'],
            'Logical review policy marker or plan mismatch')
    core = {k: v for k, v in record.items() if k != 'isolation_notice'}
    receipt = core['independence']
    require(receipt['workflow_policy'] == POLICY and receipt['schema'] == 'hg-logical-review-process-v1' and
            'windows_roles' not in receipt, 'Wrong logical process receipt')
    # Reuse the existing live-process and evidence checks without accepting a
    # logical record at the technical policy boundary.
    core['independence'] = dict(receipt, workflow_policy=WORKFLOW_POLICY, schema='hg-reviewer-independence-v1')
    validate_record(core, binding, g4, task_id, command, mandatory=True)
    validate_candidate_regression(record['packet'], g4['source_identity'])


def validate_candidate_regression(packet, expected_source):
    regression = strict_json(packet['contents']['candidate-regression.json'])
    require(regression == {'schema': 'hg-fingerprint-v3-candidate-regression-v1',
                           'source_identity': expected_source, 'exit_code': 0} and
            type(regression['exit_code']) is int and bool(packet['contents']['candidate-regression.log'].strip()),
            'Missing or misbound isolated candidate regression')
