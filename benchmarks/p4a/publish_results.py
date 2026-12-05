"""Package only named synthetic outputs; never scan a production/runtime directory."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[2]
SUMMARY=['production-summary.jsonl','index-summary.jsonl','graph-summary.jsonl','dns-summary.jsonl',
         'production-environment.json','python-environment.json','monitor-compatibility.json',
         'index-compatibility.json','capacity-boundaries.json','dns-async-trials.json','policy-budget.jsonl']
RAW=['production-samples.jsonl','index-samples.jsonl','graph-samples.jsonl','dns-samples.jsonl']
SOURCE=['rc2/source/HostsGuardian.Core/Services/TopologyProjection.cs',
        'rc2/source/HostsGuardian.Core/Services/PolicyCanonicalization.cs',
        'rc2/source/HostsGuardian.Core/Services/PolicyEvidenceBudget.cs',
        'rc2/source/HostsGuardian.Core/Services/LanObservationStore.cs',
        'rc2/source/HostsGuardian.Core/Services/DeviceIdentityProjection.cs',
        'rc2/source/HostsGuardian.Core/Services/RegisteredMacCorrelation.cs',
        'rc2/source/HostsGuardian.Core/Services/PassiveIdentityEvidence.cs',
        'rc2/source/HostsGuardian.DnsEngine/NetworkInfrastructureDiscovery.cs',
        'rc2/source/HostsGuardian.DnsEngine/DeviceDnsDiagnosticsStore.cs',
        'rc2/source/HostsGuardian.DnsEngine/LocalMonitorStatusPublisher.cs',
        'rc2/source/HostsGuardian.DnsEngine/DnsProxyServer.cs',
        'rc2/source/HostsGuardian.DnsEngine/TcpDnsServer.cs',
        'rc2/source/HostsGuardian.DnsEngine/UpstreamDnsForwarder.cs',
        'linux-monitor/topology.py','linux-monitor/topology_ui.py']


def publish(source,target,implementation=False):
    target=target.resolve()
    if not target.is_relative_to((ROOT/'benchmarks/p4a/results').resolve()):
        raise ValueError('Publish target must be inside benchmarks/p4a/results')
    changed=subprocess.check_output(['git','diff','HEAD','--name-only','--','rc2','linux-monitor'],cwd=ROOT,text=True)
    if changed.strip():raise ValueError('Product source changed; re-audit baseline before packaging')
    if target.exists() and any(target.iterdir()):raise ValueError('Refusing to overwrite retained results')
    target.mkdir(parents=True,exist_ok=True)
    summaries=(['implementation-summary.jsonl','implementation-environment.json','graph-summary.jsonl',
                'python-environment.json','monitor-compatibility.json','capacity-boundaries.json','policy-budget.jsonl']
               if implementation else SUMMARY)
    raw_names=['implementation-samples.jsonl','graph-samples.jsonl'] if implementation else RAW
    for name in summaries:
        # Portable publication bytes; raw gzip retains the original recording bytes.
        (target/name).write_bytes((source/name).read_bytes().replace(b'\r\n',b'\n'))
    counts={}
    for name in raw_names:
        data=(source/name).read_bytes();counts[name]=len(data.splitlines())
        with (target/(name+'.gz')).open('wb') as stream:
            with gzip.GzipFile(filename='',fileobj=stream,mode='wb',mtime=0) as compressed:compressed.write(data)
    manifest=dict(baselineCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),seed=20261201,
        samplesPerTimingCase=200,warmup=5,rawSampleCounts=counts,
        hardware=dict(cpu='AMD Ryzen 7 8845HS',physicalCores=8,logicalProcessors=16),
        scope='Windows workstation, all synthetic; no production contact, sockets or discovery',
        limitations=['One workstation and process per suite; no affinity or frequency lock; background desktop activity not suppressed',
                    'Some final Monitor helper timing overlapped the initial DNS model run; final DNS results rerun after semantic fixture correction',
                    'Python hash seed not pinned in recorded run; generated data and numeric seed are deterministic',
                    '200 observations per timing case give descriptive P99, only about two tail observations; not a stable latency SLO',
                    'C# cpuBlockMs includes JSONL recording; wall and allocatedBytes exclude recording',
                    'Python tracemalloc measures a separate call net/peak, not cumulative allocation or total RSS',
                    'Exact Core methods receive synthetic data; extended Python model is not a production-capacity claim',
                    'Fixture policies at 250/500/1000 registrations fail the unchanged 49152-byte canonical policy budget; direct Core stress seams only',
                    'GTK/Cairo widget paint and production concurrency/lock contention were not benchmarked'],
        sourceBlobs={name:subprocess.check_output(['git','rev-parse','HEAD:'+name],cwd=ROOT,text=True).strip() for name in SOURCE})
    if implementation:
        measured_sources=SOURCE+['rc2/source/HostsGuardian.Core/Services/IdentityProjectionIndex.cs',
            'rc2/source/HostsGuardian.Core/Services/ObservationProjectionIndex.cs',
            'rc2/source/HostsGuardian.Core/Models/ProjectionCompleteness.cs',
            'rc2/source/HostsGuardian.RegressionTests/Fixtures/LegacyDeviceIdentityProjection.cs',
            'rc2/source/HostsGuardian.RegressionTests/Fixtures/LegacyTopologyProjection.cs',
            'benchmarks/p4a/ProductionProbe/Program.cs','benchmarks/p4a/ProductionProbe/ProductionProbe.csproj',
            'benchmarks/p4a/graph_bench.py']
        manifest.update(mode='implementation',comparisonCommit='692a845f4dce83b169dd8bbf75c209824a33e619',
            sourceBlobs={name:subprocess.check_output(['git','rev-parse','HEAD:'+name],cwd=ROOT,text=True).strip() for name in measured_sources},
            scope='Windows workstation, synthetic method calls; native Linux functional tests documented separately',
            limitations=[
                'One workstation/process per suite; no affinity/frequency lock; background desktop activity not suppressed',
                'Final C# and Monitor suites run sequentially after functional tests; preserved legacy and current methods share their respective process',
                '200 samples per case yield descriptive P99, about two tail observations; not a latency SLO',
                'C# wall/allocation exclude JSONL recording; CPU blocks include it; allocation covers all process threads',
                'Concurrent stage is one eight-reader batch plus invalidation, not individual request latency or live Engine contention',
                'Heap/RSS are process context; Python traced net/peak is one separately instrumented call, not cumulative allocation',
                '250/500/1000 policies exceed unchanged 49152-byte admission budget; direct stress seams only',
                'Publisher serialization uses a synthetic LocalMonitorSnapshot, without OS discovery or service startup',
                'GTK/Cairo redraw is functionally accepted on native Linux, not timed; no production capacity claim',
                'Python hash seed not pinned; generated fixtures and numeric seed deterministic'])
    manifest['files']={p.name:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in target.iterdir() if p.name!='manifest.json' and p.is_file()}
    (target/'manifest.json').write_bytes((json.dumps(manifest,indent=2)+'\n').encode('utf-8'))
    print(json.dumps(dict(published=len(manifest['files']),rawSampleCounts=counts,totalRawSamples=sum(counts.values()))))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--input',required=True,type=Path);parser.add_argument('--target',required=True,type=Path)
    parser.add_argument('--implementation',action='store_true')
    args=parser.parse_args();publish(args.input,args.target,args.implementation)
