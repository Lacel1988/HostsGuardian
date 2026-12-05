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


def publish(source,target):
    target=target.resolve()
    if not target.is_relative_to((ROOT/'benchmarks/p4a/results').resolve()):
        raise ValueError('Publish target must be inside benchmarks/p4a/results')
    changed=subprocess.check_output(['git','diff','HEAD','--name-only','--','rc2','linux-monitor'],cwd=ROOT,text=True)
    if changed.strip():raise ValueError('Product source changed; re-audit baseline before packaging')
    target.mkdir(parents=True,exist_ok=True)
    for name in SUMMARY:
        # Portable publication bytes; raw gzip retains the original recording bytes.
        (target/name).write_bytes((source/name).read_bytes().replace(b'\r\n',b'\n'))
    counts={}
    for name in RAW:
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
    manifest['files']={p.name:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in target.iterdir() if p.name!='manifest.json' and p.is_file()}
    (target/'manifest.json').write_bytes((json.dumps(manifest,indent=2)+'\n').encode('utf-8'))
    print(json.dumps(dict(published=len(manifest['files']),rawSampleCounts=counts,totalRawSamples=sum(counts.values()))))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--input',required=True,type=Path);parser.add_argument('--target',required=True,type=Path)
    args=parser.parse_args();publish(args.input,args.target)
