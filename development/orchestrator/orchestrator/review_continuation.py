"""Explicit single-review continuation of an anchored, terminal managed run."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import time
from types import SimpleNamespace

from .budget import ExecutionBudget, checkpoint
from .decisions import ExecutionFailure
from .development import evidence_directory
from .governance import revalidation_git_state, source_identity
from .ledger import Ledger, evidence_hash, read_evidence, require, strict_json
from .model import Operation, StateMachine, Task, TaskState
from .reviewer import prepare, run_review

SCHEMA = 'hg-review-continuation-v1'
RECEIPT = 'hg-review-continuation-receipt-v1'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path):
    return strict_json(read_evidence(path).decode('utf-8'))


def anchored_parent(path, anchor):
    raw = read_evidence(path)
    require(sha(raw) == anchor, 'Original ledger differs from trusted anchor')
    events = Ledger._events(raw)
    require(len(events) >= 3, 'Incomplete original ledger')
    binding = events[0]['run_binding']
    task_id = events[0]['task_id']
    start, failed = events[-2:]
    require(start['event'] == 'REVIEW_START' and start['state'] == 'VERIFYING'
            and failed['event'] == 'TRANSITION' and failed['state'] == 'FAILED'
            and failed['result'] == {'from': 'VERIFYING', 'to': 'FAILED'},
            'Expected a terminal failure immediately after reviewer dispatch')
    for event in (start, failed):
        require(event['run_binding'] == binding and event['task_id'] == task_id
                and event['task']['id'] == task_id and event['task']['state'] == event['state'],
                'Original terminal task binding mismatch')
    require(start['worker'] == 'IndependentReviewer'
            and start['result']['task_id'] == task_id, 'Original reviewer binding mismatch')
    prefix = events[:-2]
    facts = Ledger._validate(prefix, binding)
    g4, = (event['result'] for event in prefix if event['event'] == 'G4_REVALIDATION')
    command, = (event['result'] for event in prefix if event['event'] == 'COMMAND_RESULT')
    g4 = {key: value for key, value in g4.items() if key not in {'binding', 'attempt'}}
    return facts, g4, command


def check_source(binding, g4):
    workspace = binding['workspace']
    root = Path(workspace['root'])
    require(root.resolve(strict=True) == root and (root / '.git').is_file(),
            'Original linked worktree unavailable')
    _, index, _ = revalidation_git_state(root)
    require('index-sha256:' + index in g4['evidence_refs'], 'Index changed since G4')
    # The existing identity includes the full HEAD, branch, index status and file hashes.
    require(source_identity(root) == g4['source_identity'], 'Source or HEAD changed since G4')


def validate_inputs(authorization, plan, budget_data):
    require(set(authorization) == {'schema', 'id', 'operator_ref', 'parent_ledger',
            'parent_sha256', 'parent_task_id', 'run_id', 'output', 'plan_identity',
            'budget_identity'} and authorization['schema'] == SCHEMA,
            'Invalid continuation authorization')
    require(all(isinstance(authorization[key], str) and authorization[key].strip()
                for key in ('id', 'operator_ref')), 'Explicit continuation authorization required')
    run_id = authorization['run_id']
    require(isinstance(run_id, str) and re.fullmatch('[0-9a-f]{32}', run_id)
            and run_id != authorization['parent_task_id'], 'Distinct continuation run ID required')
    require(authorization['plan_identity'] == evidence_hash(plan)
            and authorization['budget_identity'] == evidence_hash(budget_data),
            'Continuation input pins changed')
    require(plan['id'] == authorization['id']
            and authorization['operator_ref'] in plan['evidence_refs'],
            'Review plan is not authorized for this continuation')
    require(budget_data.get('max_attempts') == 1 and budget_data.get('retry_transient') is False,
            'Continuation requires one attempt without retry')


def continuation_binding(facts, authorization):
    # The plan pins this binding, so its own digest is checked separately.
    return {**facts['binding'], 'continuation': {
        key: value for key, value in authorization.items() if key != 'plan_identity'}}


def verify_receipt(authorization, plan, budget_data, expected_sha256):
    """Verify a separately pinned receipt and both ledgers without starting a process."""
    validate_inputs(authorization, plan, budget_data)
    output = Path(authorization['output'])
    raw = read_evidence(output / 'review-receipt.json')
    require(sha(raw) == expected_sha256, 'Continuation receipt pin mismatch')
    receipt = strict_json(raw.decode('utf-8'))
    facts, g4, command = anchored_parent(Path(authorization['parent_ledger']), authorization['parent_sha256'])
    binding = continuation_binding(facts, authorization)
    run_id = authorization['run_id']
    require(facts['task_id'] == authorization['parent_task_id'], 'Original task mismatch')
    ledger_raw = read_evidence(output / 'events.jsonl')
    events = Ledger._events(ledger_raw)
    require([(event['event'], event['state']) for event in events] == [
        ('CREATED', 'PLANNING'), ('TRANSITION', 'QUEUED'), ('TRANSITION', 'RUNNING'),
        ('TRANSITION', 'VERIFYING'), ('REVIEW_START', 'VERIFYING'),
        ('REVIEW_RESULT', 'VERIFYING'), ('TRANSITION', 'COMPLETE')], 'Invalid continuation ledger sequence')
    require(all(event['task_id'] == run_id and event['task']['id'] == run_id
                and event['task']['state'] == event['state'] and event['run_binding'] == binding
                for event in events), 'Continuation ledger binding mismatch')
    start, result = events[4:6]
    review = result['result']
    require(start['worker'] == result['worker'] == 'IndependentReviewer'
            and start['result'] == {'authorization': plan, 'task_id': run_id,
                                    'package_sha256': evidence_hash(review['packet'])}
            and review['authorization'] == plan, 'Continuation reviewer plan mismatch')
    Ledger.require_independent_review(review, binding, g4, run_id, command)
    g3 = receipt['g3']
    require(g3['attempts'] == g3['max_attempts'] == 1 and g3['retry_transient'] is False
            and math.isclose(g3['total_timeout_seconds'], budget_data['total_timeout_seconds'])
            and 0 <= g3['elapsed_seconds'] < g3['total_timeout_seconds'], 'Invalid continuation G3 evidence')
    require(receipt == receipt_data(authorization, facts, binding, review, sha(ledger_raw), g3),
            'Continuation receipt differs from evidence')
    return receipt


def receipt_data(authorization, facts, binding, review, ledger_hash, g3):
    return {'schema': RECEIPT, 'run_id': authorization['run_id'], 'parent_task_id': facts['task_id'],
            'parent_sha256': authorization['parent_sha256'], 'binding_identity': evidence_hash(binding),
            'authorization_identity': evidence_hash(authorization), 'g4_identity': facts['g4_identity'],
            'review_identity': evidence_hash(review), 'ledger_sha256': ledger_hash, 'g3': g3, 'g6': 'PENDING'}


def run(authorization, plan, budget_data, *, started, cancel):
    validate_inputs(authorization, plan, budget_data)
    budget = ExecutionBudget.load(budget_data, started=started)
    budget.cancel = cancel
    with budget.activate():
        parent = Path(authorization['parent_ledger'])
        require(parent.is_absolute() and parent.resolve(strict=True) == parent,
                'Canonical original ledger path required')
        facts, g4, command = anchored_parent(parent, authorization['parent_sha256'])
        require(facts['task_id'] == authorization['parent_task_id'], 'Original task mismatch')
        binding = continuation_binding(facts, authorization)
        root = binding['workspace']['root']
        output = evidence_directory(root, Path(authorization['output']))
        require(str(output) == authorization['output'] and output.name == authorization['run_id']
                and output.parent.is_dir() and parent.parent != output
                and parent.parent not in output.parents and output not in parent.parents,
                'Fresh external continuation directory required')
        for key in ('package', 'codex_home', 'executable'):
            path = Path(plan[key])
            require(output != path and output not in path.parents and path not in output.parents,
                    'Continuation output overlaps reviewer input')
        operation_data = dict(binding['operation'])
        operation_data['argv'] = tuple(operation_data['argv'])
        operation = Operation(**operation_data)
        worker = SimpleNamespace(
            profile=SimpleNamespace(root=root, baseline=binding['workspace']['baseline']),
            authorization=SimpleNamespace(id=binding['authorization']['id']),
            operation_binding=lambda operation: binding,
            evidence_binding=binding,
            revalidation_decision=SimpleNamespace(source_identity=g4['source_identity'], to_dict=lambda: g4),
        )
        data = prepare(plan, worker, operation)
        require(data['manifest']['source_identity'] == g4['source_identity']
                and data['manifest']['revision'] == worker.profile.baseline, 'Stale continuation packet')
        check_source(binding, g4)
        # The authorized path is consumed even if the process or finalization fails.
        output.mkdir(exist_ok=False)
        ledger = Ledger(output / 'events.jsonl', binding=binding)
        task = Task('G5-REVIEW-ONLY', 'Review inherited Developer/G4 evidence', ['independent-review'],
                    id=authorization['run_id'])
        machine = StateMachine(task, ledger)
        machine.transition(TaskState.QUEUED, 'Explicit continuation authorized')
        machine.transition(TaskState.RUNNING, 'Verify inherited evidence')
        try:
            check_source(binding, g4)
            require(sha(read_evidence(parent)) == authorization['parent_sha256'],
                    'Original evidence changed')
            task.results.append(command)
            machine.transition(TaskState.VERIFYING, 'Inherited Developer result and G4 verified')
            budget.begin_attempt(SimpleNamespace(id=authorization['id']))
            review = run_review(plan, worker, operation, machine, ledger)
            Ledger.require_independent_review(review, binding, g4, task.id, command)
            check_source(binding, g4)
            require(sha(read_evidence(parent)) == authorization['parent_sha256'],
                    'Original evidence changed during continuation')
            require(sha(read_evidence(ledger.path)) == ledger.raw_hash.hexdigest(),
                    'Continuation ledger changed')
            machine.transition(TaskState.COMPLETE, 'Independent review-only evidence verified')
            checkpoint()
            receipt = receipt_data(authorization, facts, binding, review,
                                   ledger.raw_hash.hexdigest(), budget.snapshot())
            pending = output / 'review-receipt.pending'
            with pending.open('x', encoding='utf-8') as stream:
                json.dump(receipt, stream, indent=2)
            checkpoint()
            pending.rename(output / 'review-receipt.json')
            return receipt
        except (ValueError, OSError, ExecutionFailure):
            if task.state == TaskState.VERIFYING or task.state == TaskState.RUNNING:
                # An exhausted budget can prevent a terminal ledger write. No receipt
                # is issued in either case, and the output directory stays consumed.
                machine.transition(TaskState.FAILED, 'Review-only continuation blocked')
            raise


def main(argv):
    started = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review-only', required=True, type=Path)
    parser.add_argument('--authorization-sha256', required=True)
    parser.add_argument('--review-plan', required=True, type=Path)
    parser.add_argument('--budget', required=True, type=Path)
    parser.add_argument('--verify-receipt-sha256')
    args = parser.parse_args(argv)
    cancel = threading.Event()
    previous = signal.signal(signal.SIGINT, lambda *_: cancel.set())
    try:
        if os.name == 'nt':
            from .windows_operator import operator_owned, require_operator
            require_operator()
        raw = read_evidence(args.review_only)
        require(sha(raw) == args.authorization_sha256, 'Operator authorization pin mismatch')
        authorization = strict_json(raw.decode('utf-8'))
        plan, budget = read_json(args.review_plan), read_json(args.budget)
        validate_inputs(authorization, plan, budget)
        if os.name == 'nt':
            operator_owned(Path(authorization['output']).parent)
        if args.verify_receipt_sha256 is not None:
            verify_receipt(authorization, plan, budget, args.verify_receipt_sha256)
            print(json.dumps({'status': 'PASS', 'mode': 'verify-review-only'}))
            return 0
        receipt = run(authorization, plan, budget, started=started, cancel=cancel)
        print(json.dumps({'status': 'PASS', 'receipt': receipt,
                          'receipt_sha256': sha(read_evidence(Path(authorization['output']) / 'review-receipt.json'))}))
        return 0
    except (ValueError, OSError, KeyError, TypeError, ExecutionFailure, subprocess.SubprocessError) as error:
        print(json.dumps({'status': 'BLOCK', 'category': type(error).__name__}))
        return 1
    finally:
        signal.signal(signal.SIGINT, previous)
