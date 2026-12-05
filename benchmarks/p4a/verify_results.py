"""Verify published sample integrity/statistics and expected synthetic boundaries."""
import argparse
from collections import defaultdict
import gzip
import hashlib
import json
import math
from pathlib import Path
import statistics


def verify(folder):
    manifest=json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
    for name,item in manifest['files'].items():
        data=(folder/name).read_bytes()
        assert len(data)==item['bytes'] and hashlib.sha256(data).hexdigest()==item['sha256'],name
    cases=0
    implementation=manifest.get('mode')=='implementation'
    for prefix in (('implementation','graph') if implementation else ('production','index','graph','dns')):
        groups=defaultdict(list)
        with gzip.open(folder/(prefix+'-samples.jsonl.gz'),'rt',encoding='utf-8') as stream:
            count=0
            for line in stream:
                row=json.loads(line);count+=1
                key=(row.get('n'),row.get('scenario'),row.get('stage'),row.get('fixture')) if prefix!='dns' else (row['profile'],row['strategy'])
                value=row['ms'] if prefix!='dns' else row['executionMs']
                assert math.isfinite(value) and value>=0
                groups[key].append((row['sample'],value))
        assert count==manifest['rawSampleCounts'][prefix+'-samples.jsonl']
        summaries=[json.loads(line) for line in (folder/(prefix+'-summary.jsonl')).read_text().splitlines()]
        for row in summaries:
            if prefix!='dns' and row.get('kind')!='timing':continue
            key=(row.get('n'),row.get('scenario'),row.get('stage'),row.get('fixture')) if prefix!='dns' else (row['profile'],row['strategy'])
            samples=groups.pop(key);cases+=1
            assert sorted(i for i,_ in samples)==list(range(200)),key
            values=sorted(v for _,v in samples)
            expected=[values[99],values[189],values[197]]
            actual=[row['p50Ms'],row['p95Ms'],row['p99Ms']] if prefix!='dns' else [row['simulationExecutionP50Ms'],row['simulationExecutionP95Ms'],row['simulationExecutionP99Ms']]
            if prefix=='dns':expected[0]=statistics.median(values)
            assert all(math.isclose(a,b,abs_tol=1e-8) for a,b in zip(expected,actual)),key
        assert not groups,'Missing summary'
    policy=[json.loads(line) for line in (folder/'policy-budget.jsonl').read_text().splitlines()]
    assert len(policy)==60
    assert all(r['canonicalAdmission']==(r['n']<=100) for r in policy)
    boundaries=json.loads((folder/'capacity-boundaries.json').read_text())
    assert boundaries==dict(networkDangling=0 if implementation else 37,networkCount=64,links=256,omittedLinks=4,gatewayMissing=1,gatewayReportedOmittedNodes=1 if implementation else 0)
    monitor=json.loads((folder/'monitor-compatibility.json').read_text())
    if implementation:
        assert sum(r['status']=='PASS' for r in monitor['fixtures'])==60
        assert sum(r['status']=='CORRECTED_AND_LEGACY_COMPATIBLE' for r in monitor['fixtures'])==1
        assert not monitor['networkNameOnlyChangeIgnoredByRenderSignature']
        coverage=[json.loads(line) for line in (folder/'implementation-summary.jsonl').read_text().splitlines() if json.loads(line).get('kind')=='coverage']
        assert len(coverage)==60 and all(r['referentialIntegrity'] and r['publisherBytes']<=131072 for r in coverage)
        print(f'RESULT_INTEGRITY_PASS timingCases={cases} rawSamples={sum(manifest["rawSampleCounts"].values())}; corrected boundaries and legacy compatibility verified')
        return
    assert sum(r['status']=='PASS' for r in monitor['fixtures'])==59
    assert sum(r['status']=='REJECTED' for r in monitor['fixtures'])==1
    assert sum(r['status']=='EXPECTED_BASELINE_DEFECT' for r in monitor['fixtures'])==1
    assert monitor['networkNameOnlyChangeIgnoredByRenderSignature']
    for row in map(json.loads,(folder/'dns-summary.jsonl').read_text().splitlines()):
        assert sum(row[k] for k in ('completed','upstreamFailed','slotExpired','rejected','queueExpired'))==row['arrivals']
        assert row['peakActive']<=16 and row['peakQueued']<=row['queueCapacity']
        if row['profile']=='idle_tcp':assert row['upstreamAttempts']==0
    print(f'RESULT_INTEGRITY_PASS timingCases={cases} rawSamples={sum(manifest["rawSampleCounts"].values())}; expected product defects preserved')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('folder',type=Path);args=parser.parse_args();verify(args.folder)
