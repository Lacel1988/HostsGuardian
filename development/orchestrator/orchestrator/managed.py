"""One reviewed local operation per invocation; no automatic authorization."""
import argparse
from contextvars import ContextVar
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import threading
import sys
import subprocess
import signal
import time
from dataclasses import asdict
from .budget import ExecutionBudget, active_budget, checkpoint
from .decisions import Decision, ExecutionFailure, Status, blocked
from .development import evidence_directory
from .governance import (Authorization, ManagedDevelopmentWorker, Profile, acceptance_pending,
                         operation_identity, profile_identity, source_identity, workspace_binding, exclusive_managed_run)
from .ledger import Ledger, WORKFLOW_POLICY
from .model import Operation, StateMachine, Task, TaskState
from .recipe import run_operation
from .human_acceptance import human_requirement, verify_human_acceptance


_protected_dispatch = ContextVar('protected_dispatch', default=False)


def read_json(path):
    checkpoint()
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON field')
            result[key] = value
        return result
    value = json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)
    checkpoint()
    return value


def main(argv=None, *, task_credential=None, task_deadline=None, checkpoint_step=None):
    started = time.monotonic()  # includes parsing, authorization and evidence preparation
    effective_args = list(sys.argv[1:] if argv is None else argv)
    diagnostic = {'--inspect', '--verify-evidence', '--verify-human-acceptance',
                  '--recovery-inspect', '--research-request', '--help', '-h'}
    privileged = {'--operator-decision', '--recover', '--review-only', '--prepare-reviewer'}
    flags = {arg.partition('=')[0] for arg in effective_args if arg.startswith('-')}
    # Host-specific launch protection. Python code already executing in the
    # trusted process is outside this boundary, as it is for the sealed loader.
    if sys.platform == 'win32' and (not flags & diagnostic or flags & privileged):
        from .windows_operator import require_operator
        release_runtime = Path(__file__).parent.parent
        try:
            require_operator()
            releases = Path(r'C:\ProgramData\HostsGuardianGovernancePilot\runtime\releases')
            if (release_runtime.name != 'runtime' or release_runtime.parent.parent != releases
                    or not _protected_dispatch.get()):
                raise PermissionError('Protected launch required')
        except OSError:
            print(json.dumps({'status': 'BLOCK', 'reason': 'Use the protected HostsGuardian runtime to dispatch.'}))
            return 1
    if '--recover' in effective_args or '--recovery-inspect' in effective_args:
        from .recovery import main as recovery_main
        return recovery_main(effective_args)
    if '--review-only' in effective_args:
        from .review_continuation import main as review_only_main
        return review_only_main(effective_args)
    if {'--supervise', '--provision-supervision', '--windows-executor'}.intersection(
            arg.partition('=')[0] for arg in effective_args):
        print(json.dumps({'status': 'BLOCK', 'reason': 'Windows-account orchestration is retired.'}))
        return 1
    if '--operator-decision' in effective_args:
        reader = argparse.ArgumentParser(allow_abbrev=False, description='Native, authenticated human G6 decision; no execution.')
        reader.add_argument('--operator-decision', choices=('ACCEPT', 'REJECT'), required=True)
        reader.add_argument('--evidence', type=Path, required=True)
        reader.add_argument('--expected-certificate', required=True)
        options = reader.parse_args(effective_args)
        try:
            from .human_acceptance import issue_interactive_acceptance
            report = issue_interactive_acceptance(options.evidence, options.expected_certificate,
                                                  options.operator_decision)
            print(json.dumps(report, ensure_ascii=True))
            return 0 if report['status'] == 'PASS' else 1
        except (OSError, ValueError, KeyError, TypeError):
            print(json.dumps({'status': 'BLOCK', 'reason': 'Authenticated human decision not issued.'}))
            return 1
    if '--research-request' in effective_args:
        from .research import main as research_main
        return research_main(effective_args)  # offline advice only; no worker/ledger/certificate
    if '--verify-human-acceptance' in effective_args:
        reader = argparse.ArgumentParser(allow_abbrev=False, description='Read-only post-execution operator acceptance; never dispatches.')
        reader.add_argument('--verify-human-acceptance', type=Path, required=True)
        reader.add_argument('--expected-certificate')
        reader.add_argument('--acceptance-record', type=Path)
        reader.add_argument('--expected-acceptance', help='Separately operator-reviewed record SHA-256')
        reader.add_argument('--require-authenticated', action='store_true')
        options = reader.parse_args(effective_args)
        report = verify_human_acceptance(options.verify_human_acceptance, options.expected_certificate,
                                         options.acceptance_record, options.expected_acceptance,
                                         require_authenticated=True)
        print(json.dumps(report, ensure_ascii=True))
        return {'PASS': 0, 'BLOCK': 1, 'PENDING': 2}[report['status']]
    if '--verify-evidence' in effective_args:
        reader = argparse.ArgumentParser(allow_abbrev=False, description='Read-only managed completion verification; never dispatches.')
        reader.add_argument('--verify-evidence', type=Path, required=True)
        reader.add_argument('--expected-certificate', help='Trusted digest captured with a successful original CLI exit')
        options = reader.parse_args(effective_args)
        report = Ledger.verify_managed(options.verify_evidence, expected_certificate=options.expected_certificate)
        print(json.dumps(report, ensure_ascii=True))
        return {'PASS': 0, 'BLOCK': 1, 'UNKNOWN': 2}[report['status']]
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--request', required=True, type=Path)
    parser.add_argument('--authorization', type=Path)
    parser.add_argument('--artifacts', type=Path)
    parser.add_argument('--inspect', action='store_true', help='Print identities only; never dispatch')
    parser.add_argument('--prepare-reviewer', type=Path,
                        help='Offline per-run configuration preparation; --artifacts is the approved parent directory')
    parser.add_argument('--plain', action='store_true')
    parser.add_argument('--budget', type=Path, help='Reviewed G3 budget JSON; required for dispatch')
    parser.add_argument('--review-plan', type=Path, help='Separate operator-reviewed, pinned single Reviewer dispatch')
    parser.add_argument('--retry-authorization', type=Path, action='append', default=[],
                        help='Reviewed fresh authorization for a subsequent attempt, in order')
    args = parser.parse_args(argv)
    unicode_output = not args.plain
    try:
        '🔴🟢🟡⚪'.encode(getattr(sys.stdout, 'encoding', None) or 'ascii')
    except (UnicodeEncodeError, LookupError):
        unicode_output = False
    token = None
    budget = None
    summary_path = None
    recovery_root = None
    recovery_success = False
    execution_scope = ExitStack()
    evidence_phase = False
    reviewer_diagnostic = None
    previous_sigint = None
    cancel = threading.Event()
    try:
        if args.prepare_reviewer is not None and (args.inspect or args.review_plan is not None or
                                                  args.budget is not None or args.retry_authorization):
            raise ValueError('Reviewer preparation cannot be combined with dispatch or inspect options')
        if not args.inspect and args.prepare_reviewer is None:
            if args.budget is None:
                raise ValueError('Explicit G3 budget required')
            budget = ExecutionBudget.load(read_json(args.budget), started=started)
            if task_deadline is not None:
                budget.deadline = min(budget.deadline, task_deadline)
            budget.cancel = cancel
            token = active_budget.set(budget)
            checkpoint()
            if threading.current_thread() is threading.main_thread():
                previous_sigint = signal.signal(signal.SIGINT, lambda *_: cancel.set())
        profile = Profile.load(read_json(args.profile))
        request = read_json(args.request)
        if set(request) != {'name', 'argv', 'cwd', 'timeout', 'category'} or not isinstance(request['argv'], list) or not all(isinstance(v, str) for v in request['argv']):
            raise ValueError('Invalid operation fields')
        request['argv'] = tuple(request['argv'])
        operation = Operation(**request)
        if args.inspect:
            print(json.dumps({**workspace_binding(profile),
                              'operation_identity': operation_identity(operation), 'dispatch': False}))
            return 0
        authorization = Authorization.load(read_json(args.authorization)) if args.authorization else None
        worker = ManagedDevelopmentWorker('ManagedLocalDevelopment', profile, authorization)
        worker.budget = budget
        retry_inputs = iter(args.retry_authorization)
        def reauthorize(attempt):
            checkpoint()
            path = next(retry_inputs, None)
            if path is None:
                budget.stop('G3_FRESH_AUTHORIZATION', 'No reviewed authorization remains for retry.')
            return Authorization.load(read_json(path))
        worker.reauthorize = reauthorize
        checkpoint()
        decision = worker.evaluate(operation)
        checkpoint()
        if decision.status != Status.PASS:
            print(json.dumps(decision.to_dict(), ensure_ascii=True))
            print(decision.render(unicode=unicode_output))
            return 1
        if args.prepare_reviewer is not None:
            if args.artifacts is None:
                raise ValueError('Approved reviewer preparation parent required')
            from .reviewer import prepare_run
            path = prepare_run(read_json(args.prepare_reviewer), worker, operation, args.artifacts)
            print(json.dumps({'review_plan': str(path), 'configuration_prepared': True,
                              'dispatch': False, 'authentication_prepared': False,
                              'workflow_approval': False}, ensure_ascii=True))
            return 0
        from .recovery import check_clear, begin, finish
        check_clear(Path(profile.root))
        review_plan = None
        if args.review_plan is not None:
            from .reviewer import check_packet_source, prepare
            review_plan = read_json(args.review_plan)
            data = prepare(review_plan, worker, operation)  # deny invalid review permission before Developer dispatch
            if _protected_dispatch.get() and operation.argv[:1] == ('owned-edits',):
                check_packet_source(data, worker.operation_binding(operation), require_edit_manifest=True)
        elif _protected_dispatch.get() and operation.argv[:1] in (('owned-edits',), ('project-check',)):
            raise ValueError('Protected development requires a bound independent review plan before dispatch')
        if args.artifacts is None:
            raise ValueError('External fresh artifacts directory required')
        run = evidence_directory(profile.root, args.artifacts)
        if task_credential is not None:
            from .windows_operator import Credential, OPERATOR_SID, token_sid
            if (not _protected_dispatch.get() or type(task_credential) is not Credential
                    or not task_credential.token or token_sid(task_credential.token) != OPERATOR_SID):
                raise PermissionError('Live protected task credential required')
        elif sys.platform == 'win32':
            from .windows_operator import Credential
            action = {'owned-edits': 'source edits', 'project-check': 'project check'}.get(operation.argv[0], 'diff-check')
            purpose = ('HostsGuardian G2 - authorize the exact managed ' + action + '\n'
                       + str(profile.root) + '\nAuthorization SHA-256: '
                       + hashlib.sha256(args.authorization.read_bytes()).hexdigest())
            execution_scope.enter_context(Credential(purpose))
        checkpoint()
        execution_scope.enter_context(exclusive_managed_run(profile))
        check_clear(Path(profile.root))
        run = evidence_directory(profile.root, args.artifacts)
        run.mkdir(parents=True, exist_ok=False)
        worker.run_evidence = run
        evidence_phase = True
        summary_path = run / 'summary.json'
        checkpoint()
        ledger = Ledger(run / 'events.jsonl', binding=worker.operation_binding(operation))
        task = Task('G1-G2-MANAGED', 'Exact authorized local operation', ['windows-development'])
        begin(Path(profile.root), operation, profile, task.id, run)
        recovery_root = Path(profile.root)
        machine = StateMachine(task, ledger)
        machine.transition(TaskState.QUEUED, 'Reviewed profile selected')
        machine.transition(TaskState.RUNNING, 'Evaluate G1/G2 at managed dispatch')
        review = None
        try:
            result = run_operation(machine, ledger, worker, operation, cancel)
            checkpoint()
            machine.transition(TaskState.VERIFYING, 'Managed operation returned successfully')
            checkpoint()
            ledger.verify_live(result=asdict(result))
            checkpoint()
            if review_plan is not None:
                from .reviewer import run_review
                review = run_review(review_plan, worker, operation, machine, ledger)
                checkpoint()
            try:
                Ledger.require_independent_review(review, worker.evidence_binding,
                    worker.revalidation_decision.to_dict(), task.id, task.results[-1])
            except (ValueError, KeyError, TypeError) as exc:
                raise ExecutionFailure('Mandatory independent review not verified.',
                    Decision(Status.BLOCK, ('G5',), 'MANDATORY_REVIEW_REQUIRED',
                        'Workflow completion requires bound, live, independent Reviewer PASS.',
                        'Stop; no retry, repair or human-acceptance bypass.')) from None
            machine.transition(TaskState.COMPLETE, 'Operation complete; final acceptance is not evaluated')
            checkpoint()
        except ExecutionFailure as exc:
            reviewer_diagnostic = getattr(exc, 'reviewer_diagnostic', None)
            if task.state not in {TaskState.COMPLETE, TaskState.FAILED, TaskState.CANCELLED}:
                machine.transition(TaskState.CANCELLED if cancel.is_set() else TaskState.FAILED, str(exc))
            decision = exc.decision or blocked('EXECUTION_FAILED', 'Managed execution did not complete successfully.')
        else:
            decision = worker.last_decision
        checkpoint()
        summary = {'dispatch_decision': decision.to_dict(), 'acceptance': acceptance_pending(operation).to_dict(),
                   'workflow_policy': WORKFLOW_POLICY,
                   'task': task.snapshot(), 'g3': budget.snapshot(),
                   'revalidation': worker.revalidation_decision.to_dict(), 'completion': 'CERTIFICATE_REQUIRED'}
        if review_plan is not None:
            summary['review'] = review
        summary_path = run / 'summary.json'
        summary_path.write_text(json.dumps(summary, indent=2), encoding='utf-8')
        checkpoint()
        completion = ledger.finalize_managed(summary_path, summary, asdict(result))
        checkpoint()
        print(json.dumps({**summary, 'completion_certificate': completion,
                          'human_acceptance': human_requirement(worker.evidence_binding, reviewed=review_plan is not None)}, ensure_ascii=True))
        print(decision.render(unicode=unicode_output))
        print(acceptance_pending(operation).render(unicode=unicode_output))
        checkpoint()  # blocked output must not turn an overrun into exit 0
        recovery_success = task.state == TaskState.COMPLETE
        budget.finished = True
        return 0 if task.state == TaskState.COMPLETE else 1
    except (ExecutionFailure, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        decision = (exc.decision if isinstance(exc, ExecutionFailure) and exc.decision is not None else
                    budget.failure if budget is not None and budget.failure is not None else
                    Decision(Status.BLOCK, ('G5',), 'EVIDENCE_INTEGRITY_FAILED',
                             'Evidence writing, validation or completion failed (' + type(exc).__name__ + ').',
                             'Stop and inspect evidence; no retry, repair or rollback.')
                    if evidence_phase and not isinstance(exc, KeyboardInterrupt) else
                    blocked('G3_CANCELLED' if isinstance(exc, KeyboardInterrupt) else 'INVALID_INPUT',
                            'Managed input, execution or evidence failed closed (' + type(exc).__name__ + ').'))
        if budget is not None:
            budget.failure = decision
        if summary_path is not None:
            # Best-effort failure publication only, never another source operation.
            try:
                failure_summary = {'dispatch_decision': decision.to_dict(),
                    'acceptance': acceptance_pending().to_dict(), 'completion': 'FAILED'}
                if reviewer_diagnostic is not None:
                    failure_summary['reviewer_diagnostic'] = reviewer_diagnostic
                summary_path.write_text(json.dumps(failure_summary, indent=2), encoding='utf-8')
            except OSError:
                pass  # exit status/stdout remain failure even if storage is unavailable
        failure_output = decision.to_dict()
        if reviewer_diagnostic is not None:
            failure_output['reviewer_diagnostic'] = reviewer_diagnostic
        print(json.dumps(failure_output, ensure_ascii=True))
        print(decision.render(unicode=unicode_output))
        return 1
    finally:
        try:
            if recovery_root is not None:
                # Evidence-only observation after timeout may fail; the durable marker remains.
                cleanup_token = active_budget.set(None)
                try:
                    with ExecutionBudget(10).activate():
                        finish(recovery_root, success=recovery_success, reason=decision.reason_code,
                               on_verified=checkpoint_step)
                except (ExecutionFailure, ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
                    if recovery_success:
                        raise
                finally:
                    active_budget.reset(cleanup_token)
        finally:
            try:
                execution_scope.close()
            finally:
                if previous_sigint is not None:
                    signal.signal(signal.SIGINT, previous_sigint)
                if token is not None:
                    active_budget.reset(token)


if __name__ == '__main__':
    raise SystemExit(main())
