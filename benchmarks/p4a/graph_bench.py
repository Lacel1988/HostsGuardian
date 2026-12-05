"""Synthetic graph research, not a discovery provider or product runtime module."""
import argparse
import ast
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import gc
import hashlib
import heapq
import importlib.util
import json
import math
from pathlib import Path
import platform
import random
import sys
import subprocess
import types
import time
import tracemalloc

ROOT = Path(__file__).resolve().parents[2]
SEED = 20261201
SCENARIOS = ('star', 'hierarchy', 'multi_network', 'isolated', 'cycle_conflict',
             'expiry', 'join_leave', 'relink', 'large_delta', 'small_delta')


@dataclass(frozen=True)
class Evidence:
    id: str
    source: str
    target: str
    layer: str
    technology: str = 'Unknown'
    expires: int = 100


def fixture(n, scenario):
    rng = random.Random(SEED + n + SCENARIOS.index(scenario))
    nodes = {f'd:{i:04}': ('Registered', f'Synthetic {i}', '') for i in range(n)}
    nodes['engine'] = ('Engine', 'Synthetic Engine', '')
    evidence = {}
    for i in range(n):
        source = f'd:{i:04}'
        if scenario == 'isolated' and i % 3:
            continue
        parent = (f'switch:{i//16}' if scenario == 'hierarchy' else
                  f'gateway:{i//8}' if scenario == 'multi_network' else
                  f'd:{(i+1)%n:04}' if scenario == 'cycle_conflict' else 'hub')
        if parent not in nodes:
            nodes[parent] = ('Infrastructure', parent, '')
        expires = 0 if scenario == 'expiry' and i % 5 == 0 else 100
        evidence[f'a:{i}'] = Evidence(f'a:{i}', source, parent, 'access',
                                     'Ethernet' if i % 2 == 0 else 'Wi-Fi', expires)
        evidence[f'dns:{i}'] = Evidence(f'dns:{i}', source, 'engine', 'dns', expires=expires)
        if scenario == 'cycle_conflict' and i % 5 == 0:
            evidence[f'c:{i}'] = Evidence(f'c:{i}', source, 'engine', 'access', 'Wi-Fi')
    # Hierarchical infrastructure has its own asserted physical links, independent of DNS.
    for node in list(nodes):
        if node.startswith('switch:'):
            evidence['uplink:'+node] = Evidence('uplink:'+node, node, 'engine', 'access', 'Ethernet')
    updated_nodes, updated_evidence = dict(nodes), dict(evidence)
    count = max(1, math.ceil(n * (.8 if scenario == 'large_delta' else .01)))
    selected = rng.sample(range(n), count)
    for i in selected:
        source = f'd:{i:04}'
        if scenario == 'join_leave':
            updated_nodes.pop(source)
            for key, edge in list(updated_evidence.items()):
                if source in (edge.source, edge.target):
                    del updated_evidence[key]
            replacement = source+'-new'
            updated_nodes[replacement] = ('Registered', 'Synthetic replacement', '')
            updated_evidence['new:'+source] = Evidence('new:'+source, replacement, 'engine', 'dns')
        else:
            updated_nodes[source] = ('Registered', 'Synthetic changed '+str(i), '')
            key = f'a:{i}'
            if key in updated_evidence:
                edge = updated_evidence[key]
                updated_evidence[key] = Evidence(key, source, 'engine', edge.layer, edge.technology)
    return nodes, evidence, updated_nodes, updated_evidence


def eligible(nodes, evidence, now):
    """Independent, deliberately simple oracle; excluded from benchmark timing."""
    valid = [e for e in evidence.values() if e.expires > now and e.source in nodes and e.target in nodes]
    return {e.id: e for e in valid if e.layer != 'access' or
            len({(other.target, other.technology) for other in valid
                 if other.layer == 'access' and other.source == e.source}) == 1}


def rebuild(nodes, evidence, now=0):
    groups = defaultdict(list)
    for edge in evidence.values():
        if edge.expires > now and edge.source in nodes and edge.target in nodes:
            groups[(edge.source, edge.layer)].append(edge)
    edges = {}
    for (_, layer), group in groups.items():
        if layer == 'access' and len({(e.target, e.technology) for e in group}) != 1:
            continue
        edges.update((e.id, e) for e in group)
    adjacency = {node: set() for node in nodes}
    for edge in edges.values():
        adjacency[edge.source].add(edge.target)
        adjacency[edge.target].add(edge.source)
    return dict(nodes), edges, adjacency


class Incremental:
    """Mutable single-owner prototype, atomic publication/rollback NOT implemented."""
    def __init__(self, nodes, evidence, now=0):
        self.nodes = dict(nodes)
        self.evidence = {}
        self.groups = defaultdict(set)
        self.incident = defaultdict(set)
        self.edges = {}
        self.by_group = defaultdict(set)
        self.adjacency = {node: set() for node in nodes}
        self.pairs = defaultdict(int)  # Multiple evidence records can support the same link.
        self.expiry = []
        self.version = defaultdict(int)
        self.last_work = 0
        self.apply({}, set(), evidence, set(), now)

    def apply(self, node_updates, node_removes, edge_updates, edge_removes, now=0):
        affected = set()
        def forget(key):
            edge = self.evidence.pop(key, None)
            if edge:
                group = (edge.source, edge.layer)
                affected.add(group)
                self.groups[group].discard(key)
                self.incident[edge.source].discard(key)
                self.incident[edge.target].discard(key)
        for node in node_removes:
            for key in list(self.incident[node]):
                forget(key)
            self.nodes.pop(node, None)
        for node, value in node_updates.items():
            self.nodes[node] = value
            self.adjacency.setdefault(node, set())
            for key in self.incident[node]:
                e = self.evidence[key]
                affected.add((e.source, e.layer))
        for key in edge_removes:
            forget(key)
        for key, edge in edge_updates.items():
            forget(key)
            self.version[key] += 1
            self.evidence[key] = edge
            self.groups[(edge.source, edge.layer)].add(key)
            self.incident[edge.source].add(key)
            self.incident[edge.target].add(key)
            affected.add((edge.source, edge.layer))
            heapq.heappush(self.expiry, (edge.expires, key, self.version[key]))
        while self.expiry and self.expiry[0][0] <= now:
            _, key, version = heapq.heappop(self.expiry)
            if self.version[key] == version:
                forget(key)
        self.last_work = sum(len(self.groups[g]) + len(self.by_group[g]) for g in affected)
        # Two phases: a moved evidence ID must be removed from its OLD group before
        # any NEW group installs it, independent of hash/set iteration order.
        for group in affected:
            for key in self.by_group.pop(group, set()):
                old = self.edges.pop(key)
                pair = tuple(sorted((old.source, old.target)))
                self.pairs[pair] -= 1
                if not self.pairs[pair]:
                    self.adjacency[old.source].discard(old.target)
                    self.adjacency[old.target].discard(old.source)
                    del self.pairs[pair]
        for group in affected:
            candidates = [self.evidence[key] for key in self.groups[group]
                          if self.evidence[key].expires > now and self.evidence[key].source in self.nodes
                          and self.evidence[key].target in self.nodes]
            if group[1] == 'access' and len({(e.target, e.technology) for e in candidates}) != 1:
                continue
            for edge in candidates:
                self.edges[edge.id] = edge
                self.by_group[group].add(edge.id)
                pair = tuple(sorted((edge.source, edge.target)))
                self.pairs[pair] += 1
                self.adjacency[edge.source].add(edge.target)
                self.adjacency[edge.target].add(edge.source)
        for node in node_removes:
            self.adjacency.pop(node, None)
        # Heap tombstones and empty index keys need bounded compaction in a real implementation.
        return self.nodes, self.edges, self.adjacency


def patch(old_nodes, old_edges, new_nodes, new_edges):
    return ({k:v for k,v in new_nodes.items() if old_nodes.get(k) != v}, old_nodes.keys()-new_nodes.keys(),
            {k:v for k,v in new_edges.items() if old_edges.get(k) != v}, old_edges.keys()-new_edges.keys())


def traverse(graph, depth=False):
    adjacency = graph[2]
    seen = set()
    components = 0
    visits = 0
    for root in adjacency:
        if root in seen:
            continue
        components += 1
        seen.add(root)
        pending = deque([root])
        while pending:
            node = pending.pop() if depth else pending.popleft()
            for other in adjacency[node]:
                visits += 1
                if other not in seen:
                    seen.add(other)
                    pending.append(other)
    return components, len(seen), visits


def union_find(graph):
    parents = {node:node for node in graph[0]}
    rank = dict.fromkeys(parents, 0)
    def find(node):
        while parents[node] != node:
            parents[node] = parents[parents[node]]
            node = parents[node]
        return node
    for edge in graph[1].values():
        a, b = find(edge.source), find(edge.target)
        if a != b:
            if rank[a] < rank[b]:
                a, b = b, a
            parents[b] = a
            if rank[a] == rank[b]:
                rank[a] += 1
    return len({find(node) for node in parents})


def stable_slots(nodes, previous):
    kept = {key:value for key,value in previous.items() if key in nodes}
    occupied = set(kept.values())
    available = (i for i in range(len(nodes)+len(previous)+1) if i not in occupied)
    for key in sorted(nodes.keys()-kept.keys()):
        kept[key] = next(available)
    return kept


def load_product():
    spec = importlib.util.spec_from_file_location('product_topology', ROOT/'linux-monitor/topology.py')
    product = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(product)
    tree = ast.parse((ROOT/'linux-monitor/topology_ui.py').read_text(encoding='utf-8-sig'))
    render = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'render')
    assignment = next(n for n in render.body if isinstance(n, ast.Assign) and any(isinstance(t,ast.Name) and t.id=='signature' for t in n.targets))
    signature = compile(ast.Expression(assignment.value), 'product-render-signature', 'eval')
    return product, lambda value: eval(signature, {'value':value, 'render_signature':product.render_signature})


def measure(operation, count, warmup=5):
    for _ in range(warmup):
        operation()
    gc.collect()
    times = []
    cpu_start = time.process_time_ns()
    for _ in range(count):
        start = time.perf_counter_ns()
        operation()
        times.append((time.perf_counter_ns()-start)/1e6)
    cpu_ms = (time.process_time_ns()-cpu_start)/1e6
    # Separate instrumented call; traced net/peak is NOT cumulative allocated bytes.
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    result = operation()
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    ordered = sorted(times)
    return dict(samples=count, p50Ms=ordered[math.ceil(count*.5)-1],
                p95Ms=ordered[math.ceil(count*.95)-1],p99Ms=ordered[math.ceil(count*.99)-1] if count>=200 else None,
                cpuBlockMs=cpu_ms, tracedNetBytes=current-before,tracedPeakBytes=peak-before), times


def run(output, count, monitor_only=False, implementation=False):
    output.mkdir(parents=True,exist_ok=True)
    product, signature = load_product()
    rows, raw = [], []
    legacy=None;legacy_signature=None
    if implementation:
        legacy=types.ModuleType('legacy_topology')
        exec(subprocess.check_output(['git','show','692a845:linux-monitor/topology.py'],cwd=ROOT).decode('utf-8-sig'),legacy.__dict__)
        old_tree=ast.parse(subprocess.check_output(['git','show','692a845:linux-monitor/topology_ui.py'],cwd=ROOT).decode('utf-8-sig'))
        old_render=next(n for n in ast.walk(old_tree) if isinstance(n,ast.FunctionDef) and n.name=='render')
        old_assignment=next(n for n in old_render.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='signature' for t in n.targets))
        old_expression=compile(ast.Expression(old_assignment.value),'legacy-render-signature','eval')
        legacy_signature=lambda value:eval(old_expression,{'value':value})
    for n in (() if monitor_only else (10,50,100,250,500,1000)):
        for scenario in SCENARIOS:
            nodes, edges, updated, changed = fixture(n,scenario)
            expected = eligible(updated,changed,0)
            graph = rebuild(nodes,edges)
            next_graph = rebuild(updated,changed)
            assert next_graph[1] == expected
            assert traverse(next_graph)[0] == traverse(next_graph,True)[0] == union_find(next_graph)
            inc = Incremental(nodes,edges)
            forward, backward = patch(nodes,edges,updated,changed),patch(updated,changed,nodes,edges)
            toggle = [False]
            def delta():
                selected = backward if toggle[0] else forward
                toggle[0] = not toggle[0]
                return inc.apply(*selected)
            assert delta()[1] == expected
            assert delta()[1] == graph[1]
            visual = lambda nd:[dict(id=k,kind=v[0],name=v[1],networkId=v[2]) for k,v in nd.items()]
            current_visual, next_visual = visual(nodes),visual(updated)
            old_layout, new_layout = product.positions(current_visual),product.positions(next_visual)
            common = nodes.keys() & updated.keys()
            moved = sum(old_layout[k]!=new_layout[k] for k in common)
            old_slots = stable_slots(nodes,{})
            new_slots = stable_slots(updated,old_slots)
            stages = {'indexed_rebuild':lambda:rebuild(updated,changed), 'bfs':lambda:traverse(next_graph),
                      'dfs_iterative':lambda:traverse(next_graph,True),'union_find_rebuild':lambda:union_find(next_graph),
                      'delta_apply':delta,'product_grid_extended_model':lambda:product.positions(next_visual),
                      'stable_slots_prototype':lambda:stable_slots(updated,old_slots)}
            for stage,operation in stages.items():
                metrics,times = measure(operation,count)
                rows.append(dict(kind='timing',n=n,scenario=scenario,stage=stage,**metrics))
                raw.extend(dict(n=n,scenario=scenario,stage=stage,sample=i,ms=ms) for i,ms in enumerate(times))
            assert inc.edges == (expected if toggle[0] else graph[1])
            rows.append(dict(kind='coverage',n=n,scenario=scenario,nodes=len(updated),evidence=len(changed),
                             edges=len(expected),missingNodes=0,missingEdges=0,falseEdges=0,
                             components=traverse(next_graph)[0],traversalNeighborVisits=traverse(next_graph)[2],
                             deltaEvidenceTouched=inc.last_work,fullEvidenceProcessed=len(changed),
                             deltaInputRecords=sum(len(x) for x in forward),modelQueries=0,
                             productGridMovedCommon=moved,commonNodes=len(common),
                             stableSlotsMovedCommon=sum(old_slots[k]!=new_slots[k] for k in common)))
            print(f'EXTENDED_PROBE {scenario} n={n}',flush=True)
    # Actual Core exports through the actual Monitor validator, at the exact synthetic clock.
    monitor=[]
    for path in sorted(output.glob('topology-*.json')):
        value=json.loads(path.read_text(encoding='utf-8-sig'))
        now=datetime.fromisoformat(value['snapshotUtc'])
        try:
            product.validate(value,now)
            status='PASS';reason=None
        except ValueError as exc:
            status='REJECTED';reason=str(exc)
        metrics,times=measure(lambda:signature(value),count)
        rows.append(dict(kind='timing',fixture=path.name,stage='product_render_signature',**metrics))
        raw.extend(dict(fixture=path.name,stage='product_render_signature',sample=i,ms=ms) for i,ms in enumerate(times))
        if status=='PASS':
            metrics,times=measure(lambda:product.validate(value,now),count)
            rows.append(dict(kind='timing',fixture=path.name,stage='product_monitor_validate',**metrics))
            raw.extend(dict(fixture=path.name,stage='product_monitor_validate',sample=i,ms=ms) for i,ms in enumerate(times))
            if legacy:
                legacy.validate(value,now)
                for stage,operation in [('legacy_monitor_validate',lambda:legacy.validate(value,now)),('legacy_render_signature',lambda:legacy_signature(value))]:
                    metrics,times=measure(operation,count)
                    rows.append(dict(kind='timing',fixture=path.name,stage=stage,**metrics))
                    raw.extend(dict(fixture=path.name,stage=stage,sample=i,ms=ms) for i,ms in enumerate(times))
        monitor.append(dict(fixture=path.name,status=status,reason=reason))
    boundary=json.loads((output/'boundary-network.json').read_text())
    if implementation:
        product.validate(boundary,datetime.fromisoformat(boundary['snapshotUtc']))
        legacy.validate(boundary,datetime.fromisoformat(boundary['snapshotUtc']))
        monitor.append(dict(fixture='boundary-network.json',status='CORRECTED_AND_LEGACY_COMPATIBLE',reason=None))
    else:
        try:
            product.validate(boundary,datetime.fromisoformat(boundary['snapshotUtc']))
            raise AssertionError('Expected current boundary rejection was not reproduced')
        except ValueError as exc:
            monitor.append(dict(fixture='boundary-network.json',status='EXPECTED_BASELINE_DEFECT',reason=str(exc)))
    # Renderer signature currently ignores network metadata even though draw reads its name.
    sample=json.loads((output/'topology-star-10.json').read_text())
    changed_network=json.loads(json.dumps(sample));changed_network['networks'][0]['name']='Synthetic renamed network'
    assert (signature(sample)==signature(changed_network)) == (not implementation)
    (output/'graph-summary.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows),encoding='utf-8')
    (output/'graph-samples.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in raw),encoding='utf-8')
    (output/'monitor-compatibility.json').write_text(json.dumps(dict(fixtures=monitor,
        networkNameOnlyChangeIgnoredByRenderSignature=not implementation,gtkCairoPaint='Not timed in this benchmark; native functional acceptance is separate'),indent=2),encoding='utf-8')
    (output/'python-environment.json').write_text(json.dumps(dict(seed=SEED,samples=count,warmup=5,
        python=platform.python_version(),os=platform.system(),release=platform.release(),machine=platform.machine(),
        cpu=platform.processor(),clock=time.get_clock_info('perf_counter')._asdict() if hasattr(time.get_clock_info('perf_counter'),'_asdict') else str(time.get_clock_info('perf_counter')),
        model='extended in-memory research; no product limits changed; no network I/O'),indent=2),encoding='utf-8')


if __name__ == '__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);parser.add_argument('--samples',type=int,default=200)
    parser.add_argument('--monitor-only',action='store_true');parser.add_argument('--implementation',action='store_true')
    args=parser.parse_args();run(args.output,args.samples,args.monitor_only,args.implementation)
