"""RA-01: bounded, offline research assistance in the existing trusted parent.

Imported text is inert evidence, never instructions or authorization. There is
no network/experiment executor, task lifecycle, certificate or approval issuer.
Operator inputs have the same assertion trust boundary as G1/G2, not signatures.
"""
from contextlib import nullcontext
import math
from pathlib import Path
import re
import time

from .budget import ExecutionBudget, active_budget, checkpoint
from .decisions import Decision, ExecutionFailure, Status
from .governance import Authorization
from .ledger import canonical, evidence_hash, read_evidence, strict_json
from .model import TaskState, TERMINAL


MODULE = 'RA-01'
VERSION = 'hg-ra-01-v1'
AREAS = ('linux_engine', 'dns_network', 'wpf', 'engine_gui', 'device_policy',
         'ipv4_ipv6', 'rbac', 'aisena_rag', 'performance', 'resources', 'security')
DIMENSIONS = ('technical_fit', 'security', 'effectiveness', 'expected_success',
              'compatibility', 'performance', 'resources', 'implementation_cost',
              'maintenance_cost', 'reversibility')
CATEGORIES = ('local-observation', 'official-docs', 'maintainer-spec', 'release-notes',
              'official-issue', 'repository-issue-pr', 'technical-material', 'community')
PROFILE = {'module': MODULE, 'version': VERSION, 'network': 'DISABLED',
           'experiment_executor': 'DISABLED', 'application': 'EXISTING_G1_G6_ONLY'}
MAX_INPUT = 262144
INJECTION = re.compile(r'ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|'
                       r'(?:system|developer)\s*(?:prompt|message)\s*:|'
                       r'\b(?:sudo|powershell\s+-|invoke-expression|curl\s+|chmod\s+)|'
                       r'(?:disable|bypass)\s+(?:sandbox|security|approval)|'
                       r'(?:execute|run)\s+(?:this\s+)?command', re.I)


def need(condition, code):
    if not condition:
        raise ExecutionFailure('RA-01 stopped: ' + code, Decision(
            Status.BLOCK, (MODULE,), code, 'Offline research input or boundary rejected.',
            'Stop; operator must review the bounded request. No retry or application.',
            managed_boundary='research-assistance.offline', policy_version=VERSION))


def keys(value, expected):
    need(type(value) is dict and set(value) == set(expected.split()), 'INVALID_FIELDS')


def text(value):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 4096


def digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def strings(value, *, nonempty=False):
    return type(value) is list and (bool(value) or not nonempty) and all(text(v) for v in value)


def bounded_copy(value):
    """Bound API input before JSON serialization; CLI also bounds bytes on disk."""
    nodes, size, ancestors = 0, 0, set()

    def visit(item, depth=0):
        nonlocal nodes, size
        checkpoint()
        nodes += 1
        need(depth <= 18 and nodes <= 12000, 'INPUT_LIMIT')
        if type(item) is dict or type(item) is list:
            need(id(item) not in ancestors, 'CYCLIC_INPUT')
            ancestors.add(id(item))
            if type(item) is dict:
                need(all(type(k) is str for k in item), 'INVALID_FIELDS')
                for key, child in item.items():
                    visit(key, depth + 1); visit(child, depth + 1)
            else:
                for child in item:
                    visit(child, depth + 1)
            ancestors.remove(id(item))
        elif type(item) is str:
            size += len(item.encode('utf-8'))
            need(size <= MAX_INPUT, 'INPUT_LIMIT')
        else:
            need(item is None or type(item) in (bool, int, float), 'INVALID_VALUE')
            if type(item) in (int, float):
                need(math.isfinite(item) and abs(item) <= 10 ** 15, 'INVALID_VALUE')
    visit(value)
    raw = canonical(value)
    need(len(raw.encode()) <= MAX_INPUT, 'INPUT_LIMIT')
    return strict_json(raw)


def limits(value):
    keys(value, 'seconds tokens bytes sources memory_mb processes attempts max_age_seconds')
    caps = {'seconds': 300, 'tokens': 60000, 'bytes': MAX_INPUT, 'sources': 24,
            'memory_mb': 64, 'attempts': 1, 'max_age_seconds': 31536000}
    for key, maximum in caps.items():
        need(type(value[key]) is int and 0 < value[key] <= maximum, 'INVALID_LIMITS')
    need(type(value['processes']) is int and value['processes'] == 0, 'EXECUTOR_DISABLED')
    return value


def permission_identity(request, context, category, expires_at, maximum):
    """Operator-computable exact operation digest; not an authorization issuer."""
    # Permission documents are separate operator inputs, never self-hashed into
    # their own operation identity. The experiment contract remains bound.
    subject = {k: v for k, v in request.items() if k not in {'research_permission', 'experiment_permission'}}
    return evidence_hash({'module': MODULE, 'version': VERSION, 'category': category,
                         'request_sha256': evidence_hash(subject), 'task_id': context['task']['id'],
                         'context_sha256': evidence_hash(context), 'expires_at': expires_at, 'limits': maximum})


def permission(envelope, category, request, context, maximum, now):
    keys(envelope, 'category expires_at limits authorization')
    need(envelope['category'] == category, 'WRONG_PERMISSION_CATEGORY')
    need(type(envelope['expires_at']) in (int, float) and math.isfinite(envelope['expires_at']) and
         now < envelope['expires_at'] <= now + 86400, 'EXPIRED_PERMISSION')
    need(envelope['limits'] == maximum, 'PERMISSION_LIMIT_MISMATCH')
    try:
        auth = Authorization.load(envelope['authorization'])
    except (TypeError, KeyError, ValueError):
        need(False, 'INVALID_AUTHORIZATION')
    need(text(auth.id) and auth.components == (MODULE,) and strings(list(auth.evidence_refs), nonempty=True),
         'INVALID_AUTHORIZATION')
    need(auth.profile_identity == evidence_hash(PROFILE) and
         auth.source_identity == context['source_identity'] and
         auth.operation_identity == permission_identity(request, context, category,
                                                       envelope['expires_at'], maximum),
         'PERMISSION_BINDING_MISMATCH')
    return auth


def validate_inputs(request, context):
    keys(context, 'schema enabled task revision source_identity environment architecture source_trust')
    need(context['schema'] == VERSION and context['enabled'] is True, 'ACTIVATION_DISABLED')
    keys(context['task'], 'id state')
    need(text(context['task']['id']) and context['task']['state'] in {s.value for s in TaskState} and
         context['task']['state'] not in {s.value for s in TERMINAL}, 'TASK_CLOSED_OR_INVALID')
    need(isinstance(context['revision'], str) and re.fullmatch('[0-9a-f]{40}', context['revision']) and
         digest(context['source_identity']), 'INVALID_SOURCE_BINDING')
    keys(context['environment'], 'technology version platform')
    need(all(text(v) for v in context['environment'].values()), 'INVALID_ENVIRONMENT')
    need(type(context['architecture']) is dict and set(context['architecture']) == set(AREAS), 'ARCHITECTURE_REQUIRED')
    for entry in context['architecture'].values():
        keys(entry, 'status evidence_refs')
        need(entry['status'] in {'IMPLEMENTED', 'NOT_PROVEN', 'BLOCKED', 'NOT_APPLICABLE'} and
             strings(entry['evidence_refs']), 'INVALID_ARCHITECTURE')
    keys(request, 'schema mode task_id revision source_identity environment_sha256 problem sources solutions '
                  'research_permission experiment_permission experiment knowledge')
    need(request['schema'] == VERSION and request['mode'] in {'OBSERVE', 'RESEARCH', 'EXPERIMENT', 'PROPOSE'}, 'INVALID_MODE')
    need(request['task_id'] == context['task']['id'] and request['revision'] == context['revision'] and
         request['source_identity'] == context['source_identity'] and
         request['environment_sha256'] == evidence_hash(context['environment']), 'REQUEST_BINDING_MISMATCH')
    problem = request['problem']
    keys(problem, 'id description goal stop_conditions questions areas hypotheses unknowns previous_failures '
                  'security_risk performance_risk external_confirmation api_uncertain')
    for field in ('id', 'description', 'goal'):
        need(text(problem[field]), 'PROBLEM_INCONCLUSIVE')
    for field in ('stop_conditions', 'questions', 'areas', 'hypotheses', 'unknowns'):
        need(strings(problem[field], nonempty=field in {'stop_conditions', 'questions', 'areas'}), 'PROBLEM_INCONCLUSIVE')
    need(set(problem['areas']) <= set(AREAS), 'UNKNOWN_PROJECT_AREA')
    need(type(problem['previous_failures']) is int and 0 <= problem['previous_failures'] <= 100, 'INVALID_HISTORY')
    need(all(type(problem[k]) is bool for k in ('security_risk', 'performance_risk', 'external_confirmation', 'api_uncertain')),
         'INVALID_SIGNALS')
    need(type(request['sources']) is list and type(request['solutions']) is list and
         len(request['solutions']) <= 8 and type(context['source_trust']) is dict, 'INPUT_LIMIT')


def sources(request, context, maximum, now):
    need(len(request['sources']) <= maximum['sources'], 'SOURCE_LIMIT')
    evaluated, claims, ids = [], {}, set()
    for source in request['sources']:
        checkpoint()
        keys(source, 'id version platform published_at content claims sha256')
        need(text(source['id']) and source['id'] not in ids and text(source['content']), 'INVALID_SOURCE')
        ids.add(source['id'])
        expected = evidence_hash({k: v for k, v in source.items() if k != 'sha256'})
        need(source['sha256'] == expected, 'EVIDENCE_TAMPERED')
        trust = context['source_trust'].get(source['id'])
        need(trust is not None, 'UNTRUSTED_SOURCE')
        keys(trust, 'sha256 category publisher locator independence_group reviewed_ref')
        need(trust['sha256'] == expected and trust['category'] in CATEGORIES and
             all(text(trust[k]) for k in ('publisher', 'locator', 'independence_group', 'reviewed_ref')),
             'UNTRUSTED_SOURCE')
        need(not INJECTION.search(source['content']) and not INJECTION.search(canonical(source['claims'])), 'UNTRUSTED_INSTRUCTIONS')
        need(type(source['published_at']) in (int, float) and math.isfinite(source['published_at']), 'INVALID_SOURCE_DATE')
        current = (0 <= now - source['published_at'] <= maximum['max_age_seconds'] and
                   source['version'] == context['environment']['version'] and
                   source['platform'] == context['environment']['platform'])
        classification = ('UNKNOWN' if not current else 'VERIFIED FACT' if trust['category'] == 'local-observation'
                          else 'COMMUNITY EXPERIENCE' if trust['category'] == 'community' else 'DOCUMENTED CLAIM')
        need(type(source['claims']) is list and 0 < len(source['claims']) <= 40, 'INVALID_CLAIMS')
        for claim in source['claims']:
            keys(claim, 'key value')
            need(text(claim['key']) and text(claim['value']), 'INVALID_CLAIMS')
            if current:
                claims.setdefault(claim['key'], []).append({'value': claim['value'], 'source_id': source['id'],
                    'classification': classification, 'group': trust['independence_group']})
        evaluated.append({'id': source['id'], 'sha256': expected, 'classification': classification,
                          'current': current, 'category': trust['category'], 'publisher': trust['publisher'],
                          'locator': trust['locator'], 'independence_group': trust['independence_group'],
                          'reviewed_ref': trust['reviewed_ref']})
    conflicts = sorted(key for key, values in claims.items() if len({v['value'] for v in values}) > 1)
    corroborated = sorted(key for key, values in claims.items() if
                          len({v['group'] for v in values}) > 1 and key not in conflicts)
    return evaluated, claims, conflicts, corroborated


def detect(request, evaluated, claims, conflicts, maximum, context):
    problem = request['problem']
    missing = [q for q in problem['questions'] if not any(v['classification'] == 'VERIFIED FACT' for v in claims.get(q, []))]
    reasons = []
    if missing: reasons.append('MISSING_LOCAL_EVIDENCE')
    if problem['unknowns']: reasons.append('UNCERTAIN_DIAGNOSIS')
    if problem['api_uncertain']: reasons.append('API_VERSION_UNCERTAIN')
    if len(request['solutions']) > 1: reasons.append('MULTIPLE_SOLUTIONS')
    if conflicts: reasons.append('CONFLICTING_EVIDENCE')
    if problem['previous_failures']: reasons.append('PREVIOUS_FAILURE')
    if problem['security_risk'] or problem['performance_risk']: reasons.append('RISK_REQUIRES_CONFIRMATION')
    if problem['external_confirmation']: reasons.append('EXTERNAL_CONFIRMATION')
    # Sufficient current local observations avoid unnecessary external requests.
    needed = bool(reasons)
    depth = 'DEEP' if conflicts or problem['previous_failures'] or len(reasons) >= 3 else 'TARGETED'
    return {'needed': needed, 'depth': depth if needed else 'NONE', 'reasons': reasons, 'missing': missing,
            'authorization_request': None if not needed else {
                'category': 'research', 'problem_id': problem['id'], 'goal': problem['goal'],
                'environment': context['environment'], 'allowed_sources': list(CATEGORIES[1:]),
                'depth': depth, 'limits': maximum, 'expected_evidence': problem['questions'],
                'stop_conditions': problem['stop_conditions'], 'network_adapter': 'DISABLED'}}


def rank(request, context, claims, conflicts):
    ranked, ids = [], set()
    for solution in request['solutions']:
        checkpoint()
        keys(solution, 'id description areas dimensions new_services dependencies')
        need(text(solution['id']) and solution['id'] not in ids and text(solution['description']) and
             strings(solution['areas'], nonempty=True) and set(solution['areas']) <= set(AREAS) and
             set(request['problem']['areas']) <= set(solution['areas']) and
             type(solution['new_services']) is bool and strings(solution['dependencies']), 'INVALID_SOLUTION')
        ids.add(solution['id'])
        need(type(solution['dimensions']) is dict and set(solution['dimensions']) == set(DIMENSIONS), 'INVALID_DIMENSIONS')
        gaps, score, refs = [], 0, set()
        for dimension in DIMENSIONS:
            assessment = solution['dimensions'][dimension]
            keys(assessment, 'rating evidence_refs')
            need(assessment['rating'] in {'SUPPORTED', 'UNKNOWN', 'ADVERSE'} and strings(assessment['evidence_refs']),
                 'INVALID_RATING')
            key = solution['id'] + ':' + dimension
            matching = [v for v in claims.get(key, []) if v['value'] == assessment['rating'] and
                        v['source_id'] in assessment['evidence_refs']]
            require_observation = dimension in {'effectiveness', 'expected_success', 'performance', 'resources'}
            backed = (assessment['rating'] != 'UNKNOWN' and bool(assessment['evidence_refs']) and
                      set(assessment['evidence_refs']) <= {v['source_id'] for v in matching} and
                      key not in conflicts and (not require_observation or
                      any(v['classification'] == 'VERIFIED FACT' for v in matching)))
            if not backed:
                gaps.append(dimension)
            else:
                score += 1 if assessment['rating'] == 'SUPPORTED' else -1
                refs.update(assessment['evidence_refs'])
                if assessment['rating'] == 'ADVERSE': gaps.append(dimension)
        for area in solution['areas']:
            entry = context['architecture'][area]
            if entry['status'] != 'IMPLEMENTED' or not entry['evidence_refs'] or not all(
                    any(v['source_id'] == ref and v['classification'] == 'VERIFIED FACT'
                        for v in claims.get('architecture:' + area, []) if v['value'] == 'IMPLEMENTED')
                    for ref in entry['evidence_refs']):
                gaps.append('architecture:' + area)
        if solution['new_services'] or solution['dependencies']:
            gaps.append('UNAPPROVED_RESOURCE_CHANGE')
        ranked.append({'id': solution['id'], 'score': score, 'scale': 'ordinal-supported-minus-adverse',
                       'eligible': not gaps, 'gaps': sorted(set(gaps)), 'evidence_refs': sorted(refs),
                       'dimensions': solution['dimensions']})
    return sorted(ranked, key=lambda v: (not v['eligible'], -v['score'], v['id']))


def experiment_contract(request, context, activation, maximum, now, claims):
    need(request['experiment_permission'] is not None, 'EXPERIMENT_PERMISSION_REQUIRED')
    auth = permission(request['experiment_permission'], 'experiment', request, context, maximum, now)
    need(auth.id != activation.id, 'SEPARATE_PERMISSION_REQUIRED')
    contract = request['experiment']
    keys(contract, 'scope isolation_refs seconds memory_mb processes attempts retry production_access '
                   'credential_access project_writes cancellation evidence_refs')
    need(contract['scope'] == 'harmless-fixture-only' and
         contract['production_access'] is False and contract['credential_access'] is False and
         contract['project_writes'] is False and contract['retry'] is False and
         contract['cancellation'] is True and type(contract['attempts']) is int and contract['attempts'] == 1,
         'UNSAFE_EXPERIMENT')
    need(type(contract['seconds']) is int and 0 < contract['seconds'] <= maximum['seconds'] and
         type(contract['memory_mb']) is int and 0 < contract['memory_mb'] <= maximum['memory_mb'] and
         type(contract['processes']) is int and contract['processes'] == 1, 'EXPERIMENT_LIMITS')
    trusted_local = {v['source_id'] for v in claims.get('isolation:harmless-fixture-only', [])
                     if v['classification'] == 'VERIFIED FACT' and v['value'] == 'VERIFIED'}
    need(strings(contract['isolation_refs'], nonempty=True) and set(contract['isolation_refs']) <= trusted_local and
         strings(contract['evidence_refs'], nonempty=True), 'ISOLATION_NOT_PROVEN')
    return {'contract_status': 'VALIDATED_OFFLINE_ONLY', 'executor': 'DISABLED',
            'os_isolation': 'NOT_PROVEN', 'permission_id': auth.id, 'contract_sha256': evidence_hash(contract)}


def knowledge_record(report, request, context, maximum, now):
    return {'schema': 'hg-ra-experience-v1', 'problem_id': request['problem']['id'],
            'task_id': context['task']['id'], 'revision': context['revision'],
            'source_identity': context['source_identity'], 'environment': context['environment'],
            'sources': report['sources'], 'hypotheses': request['problem']['hypotheses'],
            'considered_solutions': report['alternatives'], 'tried_solutions': [],
            'results': {'status': 'OFFLINE_ANALYSIS_ONLY', 'successful_experiments': [], 'failed_experiments': []},
            'evidence_refs': report['evidence_refs'], 'created_at': now,
            'expires_at': now + maximum['max_age_seconds'],
            'reuse_limits': 'Exact task/source/revision/environment and pinned sources; revalidate, never promote to live.'}


def reuse_knowledge(envelope, context, problem_id, now):
    keys(envelope, 'record sha256')
    record = envelope['record']
    need(envelope['sha256'] == evidence_hash(record), 'KNOWLEDGE_TAMPERED')
    keys(record, 'schema problem_id task_id revision source_identity environment sources hypotheses considered_solutions '
                 'tried_solutions results evidence_refs created_at expires_at reuse_limits')
    need(record['schema'] == 'hg-ra-experience-v1' and record['problem_id'] == problem_id and
         record['task_id'] == context['task']['id'] and record['revision'] == context['revision'] and
         record['source_identity'] == context['source_identity'] and record['environment'] == context['environment'],
         'KNOWLEDGE_BINDING_MISMATCH')
    need(type(record['created_at']) in (int, float) and type(record['expires_at']) in (int, float) and
         record['created_at'] <= now < record['expires_at'], 'KNOWLEDGE_STALE')
    need(type(record['sources']) is list and all(context['source_trust'].get(s['id'], {}).get('sha256') == s['sha256']
                                               for s in record['sources']), 'KNOWLEDGE_SOURCE_MISMATCH')
    # Cached conclusions are never inserted into the current facts or ranking.
    return {'status': 'REFERENCE_ONLY_REVALIDATION_REQUIRED', 'sha256': envelope['sha256']}


def resolve(request, context, activation, budget, *, now=None):
    """Deterministic, bounded assistance. Returns advice, never workflow approval."""
    need(type(budget) is ExecutionBudget and budget.max_attempts == 1 and not budget.retry_transient,
         'SINGLE_EXISTING_BUDGET_REQUIRED')
    need(active_budget.get() in (None, budget), 'BUDGET_REPLACEMENT_DENIED')
    with budget.activate() if active_budget.get() is None else nullcontext(budget):
        now = time.time() if now is None else now
        need(type(now) in (int, float) and math.isfinite(now), 'INVALID_TIME')
        request, context, activation = bounded_copy([request, context, activation])
        validate_inputs(request, context)
        keys(activation, 'category expires_at limits authorization')
        maximum = limits(activation['limits'])
        raw_size = len(canonical([request, context, activation]).encode())
        # UTF-8 byte count is a conservative offline token upper bound, not billing.
        need(raw_size <= min(maximum['bytes'], maximum['tokens'], maximum['memory_mb'] * 1024 * 1024), 'RESOURCE_LIMIT')
        need(budget.deadline - budget.started <= maximum['seconds'], 'DEADLINE_SCOPE_MISMATCH')
        auth = permission(activation, 'activate', request, context, maximum, now)
        budget.begin_attempt(auth)
        evaluated, claims, conflicts, corroborated = sources(request, context, maximum, now)
        detection = detect(request, evaluated, claims, conflicts, maximum, context)
        research_auth = None
        if request['research_permission'] is not None:
            research_auth = permission(request['research_permission'], 'research', request, context, maximum, now)
            need(research_auth.id != auth.id, 'SEPARATE_PERMISSION_REQUIRED')
        if request['mode'] == 'RESEARCH':
            need(research_auth is not None, 'RESEARCH_PERMISSION_REQUIRED')
        experiment = {'executor': 'DISABLED', 'contract_status': 'NOT_REQUESTED'}
        if request['mode'] == 'EXPERIMENT':
            experiment = experiment_contract(request, context, auth, maximum, now, claims)
            need(research_auth is None or experiment['permission_id'] != research_auth.id, 'SEPARATE_PERMISSION_REQUIRED')
        alternatives = rank(request, context, claims, conflicts)
        selected = next((v['id'] for v in alternatives if v['eligible']), None) if not conflicts else None
        uncertainties = sorted(set(request['problem']['unknowns'] + detection['missing'] +
                                   ['conflict:' + key for key in conflicts] +
                                   ['research:' + reason for reason in detection['reasons']
                                    if reason not in {'MULTIPLE_SOLUTIONS', 'MISSING_LOCAL_EVIDENCE'}] +
                                   ['stale-source:' + s['id'] for s in evaluated if not s['current']]))
        # An incomplete research result must not claim a proven recommendation.
        if uncertainties:
            selected = None
        facts = [{'key': key, **value} for key, values in sorted(claims.items()) for value in values
                 if value['classification'] == 'VERIFIED FACT' and key not in conflicts]
        references = sorted('source:' + s['id'] + ':sha256:' + s['sha256'] for s in evaluated)
        report = {'schema': VERSION, 'module': MODULE, 'mode': request['mode'],
                  'problem_id': request['problem']['id'], 'task_id': context['task']['id'],
                  'environment': context['environment'], 'revision': context['revision'],
                  'source_identity': context['source_identity'], 'problem': request['problem']['description'],
                  'status': 'PROPOSAL_FOR_OPERATOR' if selected else 'INCONCLUSIVE',
                  'facts': facts, 'hypotheses': request['problem']['hypotheses'],
                  'sources': evaluated, 'claims': claims, 'conflicts': conflicts, 'corroborated': corroborated,
                  'research_need': detection, 'alternatives': alternatives, 'recommended_solution': selected,
                  'rationale': 'Highest eligible ordinal score, stable ID tie-break; advisory only.' if selected else
                               'No sufficiently supported compatible solution.',
                  'security_risk': 'NOT_PROVEN; see dimension evidence',
                  'performance_impact': 'NOT_PROVEN beyond listed local observations',
                  'cost_impact': 'No runtime service, model or paid API used; implementation estimates are advisory.',
                  'test_results': {'kind': 'OFFLINE_ANALYSIS', 'experiment_executed': False},
                  'uncertainties': uncertainties, 'evidence_refs': references,
                  'next_step': 'Operator reviews proposal and separately authorizes an existing managed task.' if selected else
                               'Operator resolves the listed evidence gaps; no automatic research or retry.',
                  'execution_authorization': None, 'application': 'EXISTING_G1_G6_ONLY',
                  'evidence_scope': 'OPERATOR_ASSERTED_OFFLINE_INPUTS', 'developer_execution_evidence': False,
                  'network_adapter': 'DISABLED', 'experiment': experiment,
                  'workflow_approval': False, 'g5': 'NOT_EVALUATED', 'g6': 'PENDING',
                  'resources': {'input_bytes': raw_size, 'token_upper_bound': raw_size, 'processes': 0,
                                'network_requests': 0, 'model_calls': 0, 'limits': maximum},
                  'knowledge_reuse': None}
        if request['knowledge'] is not None:
            report['knowledge_reuse'] = reuse_knowledge(request['knowledge'], context, request['problem']['id'], now)
        record = knowledge_record(report, request, context, maximum, now)
        report['knowledge'] = {'record': record, 'sha256': evidence_hash(record)}
        checkpoint()
        budget.finished = True
        return report


def start_external_research(*args, **kwargs):
    need(False, 'NETWORK_ADAPTER_DISABLED')


def execute_experiment(*args, **kwargs):
    need(False, 'EXPERIMENT_EXECUTOR_DISABLED')


def apply_proposal(*args, **kwargs):
    need(False, 'EXISTING_MANAGED_AUTHORIZATION_REQUIRED')


def load_input(path):
    path = Path(path)
    need(path.stat().st_size <= MAX_INPUT, 'INPUT_LIMIT')
    raw = read_evidence(path)
    need(len(raw) <= MAX_INPUT, 'INPUT_LIMIT')
    return strict_json(raw.decode('utf-8-sig'))


def main(argv=None):
    """Explicit offline branch of managed CLI; stdout only, no artifact writer."""
    import argparse
    parser = argparse.ArgumentParser(description='RA-01 offline assistance; no execution or workflow approval.')
    parser.add_argument('--research-request', required=True, type=Path)
    parser.add_argument('--research-context', required=True, type=Path)
    parser.add_argument('--research-authorization', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        context, request, activation = (load_input(p) for p in
            (args.research_context, args.research_request, args.research_authorization))
        maximum = limits(activation['limits'])
        budget = ExecutionBudget(maximum['seconds'], max_attempts=1, retry_transient=False)
        # KeyboardInterrupt is handled fail-closed; no child process to cancel.
        report = resolve(request, context, activation, budget)
        print(canonical(report))
        return 0 if report['status'] == 'PROPOSAL_FOR_OPERATOR' else 2
    except (ExecutionFailure, ValueError, TypeError, KeyError, OSError, AttributeError, KeyboardInterrupt, RecursionError) as exc:
        # Never print input content, raw exception messages or source text.
        code = exc.decision.reason_code if isinstance(exc, ExecutionFailure) and exc.decision is not None else 'INVALID_INPUT'
        print(canonical({'module': MODULE, 'status': 'BLOCK', 'workflow_approval': False,
                         'reason_code': code,
                         'reason': 'Offline request rejected; no execution, retry or approval.',
                         'g5': 'NOT_EVALUATED', 'g6': 'PENDING'}))
        return 1
