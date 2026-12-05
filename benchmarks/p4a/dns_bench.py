"""Admission research: deterministic virtual upstream plus isolated async service.

No sockets, DNS config, policy, environment input, external queries or Engine instance.
Simulation execution cost is not DNS throughput; virtual latency is not measured RTT.
"""
import argparse
import asyncio
from collections import deque
import heapq
import json
import math
from pathlib import Path
import random
import statistics
import time
import tracemalloc

SEED=20261201


def workload(profile, count=1000):
    rng=random.Random(SEED)
    rows=[]
    for i in range(count):
        arrival=0 if profile=='burst' else i*(1 if profile=='steady' else .1)
        cost=1.0;attempts=1;success=True
        if profile in ('slow','burst'):
            cost=20.0
        elif profile=='tail':
            cost=200.0 if rng.random()<.05 else 1.0
        elif profile=='retry':
            # Source upper-bound shape: (retry+1) * endpoint count * per-attempt timeout.
            cost=600.0;attempts=6;success=False  # timeout100, retry2, primary+fallback
        elif profile=='idle_tcp':
            arrival=0;cost=30000.0;success=False;attempts=0 # Occupied connection slots, NOT DNS requests.
        rows.append((arrival,cost,attempts,success))
    return rows


def simulate(rows, strategy, capacity=16, queue_capacity=32, wait_deadline=20):
    events=[]
    for i,row in enumerate(rows):
        heapq.heappush(events,(row[0],2,i)) # Completions/expiry before equal-time arrivals.
    states=['new']*len(rows)
    pending=deque()
    active=queued=peak_active=peak_queued=attempts=0
    completed=failed=rejected=expired=late=0
    latencies=[]
    def start(index,now):
        nonlocal active,peak_active,attempts
        states[index]='active';active+=1;peak_active=max(peak_active,active)
        attempts+=rows[index][2]
        heapq.heappush(events,(now+rows[index][1],0,index))
    while events:
        now,kind,index=heapq.heappop(events)
        if kind==0:
            active-=1;states[index]='done'
            if rows[index][3]:
                completed+=1;latencies.append(now-rows[index][0])
                late+=now-rows[index][0]>250
            else:
                failed+=1
            while pending and active<capacity:
                candidate=pending.popleft()
                if states[candidate]!='queued':
                    continue
                queued-=1
                if strategy=='bounded_queue' and now-rows[candidate][0]>=wait_deadline:
                    states[candidate]='expired';expired+=1;continue
                start(candidate,now)
        elif kind==1:
            if states[index]=='queued':
                states[index]='expired';queued-=1;expired+=1
        elif active<capacity:
            start(index,now)
        elif strategy=='drop_new':
            states[index]='rejected';rejected+=1
        else:
            limit=queue_capacity if strategy=='bounded_queue' else 64
            if queued>=limit:
                states[index]='rejected';rejected+=1
            else:
                states[index]='queued';queued+=1;peak_queued=max(peak_queued,queued);pending.append(index)
                if strategy=='bounded_queue':
                    heapq.heappush(events,(now+wait_deadline,1,index))
    assert completed+failed+rejected+expired==len(rows)
    assert active==queued==0 and peak_active<=capacity
    ordered=sorted(latencies)
    percentile=lambda q:ordered[math.ceil(q*len(ordered))-1] if ordered else None
    slot_expired=failed if rows and all(row[2]==0 for row in rows) else 0
    return dict(arrivals=len(rows),completed=completed,upstreamFailed=failed-slot_expired,slotExpired=slot_expired,rejected=rejected,
                queueExpired=expired,completedAfter250ms=late,peakActive=peak_active,peakQueued=peak_queued,
                upstreamAttempts=attempts,virtualP50Ms=percentile(.5),virtualP95Ms=percentile(.95),
                virtualP99Ms=percentile(.99) if len(ordered)>=200 else None,
                virtualMakespanMs=now,capacity=capacity,queueCapacity=queue_capacity if strategy=='bounded_queue' else 64 if strategy=='receive_pause_kernel_model' else 0,
                payloadStorageBoundBytes=(capacity+(queue_capacity if strategy=='bounded_queue' else 64 if strategy=='receive_pause_kernel_model' else 0))*4096)


async def async_trial(strategy, service_ms, count=128, capacity=16, queue_size=32):
    """Real coroutine scheduling and bounded memory, synthetic non-network upstream."""
    active=peak=admitted=0
    latencies=[]
    queue=asyncio.Queue(queue_size)
    async def upstream(stamp):
        nonlocal active,peak
        active+=1;peak=max(peak,active)
        try:
            await asyncio.sleep(service_ms/1000)
            latencies.append((time.perf_counter_ns()-stamp)/1e6)
        finally:
            active-=1
    async def worker():
        while True:
            stamp=await queue.get()
            if stamp is None:
                queue.task_done();return
            try:await upstream(stamp)
            finally:queue.task_done()
    tasks=[];workers=[];rejected=0
    cpu=time.process_time_ns();start=time.perf_counter_ns()
    if strategy=='bounded_queue':
        workers=[asyncio.create_task(worker()) for _ in range(capacity)]
        # Yield after each arrival; same synthetic scheduler, no sender-rate throughput claim.
        for _ in range(count):
            try:queue.put_nowait(time.perf_counter_ns());admitted+=1
            except asyncio.QueueFull:rejected+=1
            await asyncio.sleep(0)
        await queue.join()
        for _ in workers:await queue.put(None)
        await asyncio.gather(*workers)
    else:
        for _ in range(count):
            tasks=[t for t in tasks if not t.done()]
            if len(tasks)>=capacity:rejected+=1
            else:
                tasks.append(asyncio.create_task(upstream(time.perf_counter_ns())));admitted+=1
            await asyncio.sleep(0)
        await asyncio.gather(*tasks)
    assert active==0 and peak<=capacity and admitted+rejected==count and len(latencies)==admitted
    return dict(strategy=strategy,syntheticServiceMs=service_ms,arrivals=count,admitted=admitted,rejected=rejected,
                peakActive=peak,wallMs=(time.perf_counter_ns()-start)/1e6,
                cpuMs=(time.process_time_ns()-cpu)/1e6,latenciesMs=latencies)


def run(output,samples):
    output.mkdir(parents=True,exist_ok=True)
    rows=[];raw=[]
    for profile in ('steady','burst','slow','tail','retry','idle_tcp'):
        inputs=workload(profile)
        for strategy in ('drop_new','bounded_queue','receive_pause_kernel_model'):
            for _ in range(5):simulate(inputs,strategy)
            times=[];cpu=time.process_time_ns()
            for i in range(samples):
                start=time.perf_counter_ns();result=simulate(inputs,strategy);ms=(time.perf_counter_ns()-start)/1e6
                times.append(ms);raw.append(dict(profile=profile,strategy=strategy,sample=i,executionMs=ms))
            cpu_ms=(time.process_time_ns()-cpu)/1e6
            tracemalloc.start();simulate(inputs,strategy);_,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
            ordered=sorted(times)
            rows.append(dict(profile=profile,strategy=strategy,**result,samples=samples,
                             simulationExecutionP50Ms=statistics.median(times),simulationExecutionP95Ms=ordered[math.ceil(.95*samples)-1],
                             simulationExecutionP99Ms=ordered[math.ceil(.99*samples)-1] if samples>=200 else None,
                             simulationCpuBlockMs=cpu_ms,simulationTracedPeakBytes=peak))
    actual=[]
    for delay in (1,20,100):
        for strategy in ('drop_new','bounded_queue'):
            asyncio.run(async_trial(strategy,delay)) # separate warmup
            for i in range(10):
                actual.append(dict(repetition=i,**asyncio.run(async_trial(strategy,delay))))
    (output/'dns-summary.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
    (output/'dns-samples.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in raw),encoding='utf-8')
    (output/'dns-async-trials.json').write_text(json.dumps(actual,indent=2),encoding='utf-8')
    print('DNS_RESEARCH_PASS virtual models=18 async trials=60; no sockets or external upstream')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);parser.add_argument('--samples',type=int,default=200)
    args=parser.parse_args();run(args.output,args.samples)
