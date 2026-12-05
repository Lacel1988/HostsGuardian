# P4/A isolated graph and admission research

These executables/scripts are outside the solution and all production composition paths. They do not read runtime state, credentials, policy files or environment configuration. They open no listener/socket, perform no discovery and contact no production host. The probe references Core and, for P4/A-I bounded serialization, Engine; it never starts the Engine. No production project references the probe. Use .NET 8-compatible SDK/runtime and Python 3.11+.

## P4/A-I implementation comparison

The original commands and defect expectations below describe the preserved P4/A run at commit `692a845f4dce83b169dd8bbf75c209824a33e619`; use that revision to reproduce that historical investigation. The corrected source uses this explicit extension of the same harness:

```powershell
dotnet run --project benchmarks/p4a/ProductionProbe/ProductionProbe.csproj -c Release -- local-artifacts/p4ai-run 200 implementation
python benchmarks/p4a/graph_bench.py --output local-artifacts/p4ai-run --samples 200 --monitor-only --implementation
python benchmarks/p4a/publish_results.py --input local-artifacts/p4ai-run --target benchmarks/p4a/results/new-implementation-run --implementation
python benchmarks/p4a/verify_results.py benchmarks/p4a/results/new-implementation-run
```

Run the C# and Python suites sequentially after functional tests. Commit validated product and harness source before publication; the unchanged-source guard still applies. Never overwrite a retained result directory. The implementation manifest pins measured Git blobs and the comparison commit. The test-only legacy identity/topology sources preserve that commit's exact method bodies; the Monitor reference is loaded from that commit with Git. All 60 current identity outputs are compared with the reference before timing. The 60 old/new Monitor checks use identical corrected Core exports; this checks payload compatibility, not the old graph's correctness.

Eight C# stages per fixture separate cold build, warm lookup, invalidation/rebuild, cold/warm full identity projection, full topology, topology JSON and actual bounded publisher serialization. Six star cases also time legacy identity/topology and an eight-reader invalidation batch. C# allocation covers all process threads; CPU includes JSONL recording while wall/allocation exclude recording. Heap/RSS are process context, not retained index size. The publisher receives synthetic snapshots and performs no OS discovery. The Monitor suite times old/current validate/signature methods; GTK/Cairo redraw is a separate native functional test. No new DNS research run or delta implementation is included.

The policy budget, limits and statistical cautions below still apply. New measurements and source/compatibility evidence are in [the implementation report](../../docs/P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md). The accepted 207400 earlier samples remain byte-identical.

## Preserved P4/A investigation

Run from the repository root (PowerShell commands; the Python commands also work on other platforms):

```powershell
python -m unittest discover -s benchmarks/p4a -p test_research.py -v
dotnet run --project benchmarks/p4a/ProductionProbe/ProductionProbe.csproj -c Release -- local-artifacts/p4a-run 200
dotnet run --project benchmarks/p4a/ProductionProbe/ProductionProbe.csproj -c Release -- local-artifacts/p4a-run 200 index
python benchmarks/p4a/graph_bench.py --output local-artifacts/p4a-run --samples 200
python benchmarks/p4a/dns_bench.py --output local-artifacts/p4a-run --samples 200
dotnet run --project benchmarks/p4a/ProductionProbe/ProductionProbe.csproj -c Release -- local-artifacts/p4a-run 200 audit
python benchmarks/p4a/publish_results.py --input local-artifacts/p4a-run --target benchmarks/p4a/results/new-run
python benchmarks/p4a/verify_results.py benchmarks/p4a/results/new-run
```

Run suites sequentially on an otherwise idle machine for comparisons. Record any overlap/noise. The retained Windows run documents its actual limitations in [the manifest](results/20261201-windows/manifest.json); reproducing exact timing values is not expected. Do not copy production data into the output directory. Publication copies only named synthetic outputs and refuses a target outside this benchmark's results directory. It verifies that product source is unchanged.

The recorded configuration is seed 20261201, five warmup calls, 200 samples per timing case and sizes 10/50/100/250/500/1000 for all ten named scenarios. Temporal scenarios use two generated frames in the extended model; the .NET probe measures their initial bounded snapshot stages, not incremental product behavior. Synthetic addresses use the benchmark-only 198.18/15 range; MACs are locally administered, names use Synthetic/.invalid and IDs are generated. Random session IDs returned by the real store are normalized only in exported fixture copies for repeatable cross-language inputs. The store itself is not modified.

`ProductionProbe` measures exact `LanObservationStore.Observe/Correlate`, `DeviceIdentityProjection.Apply`, `TopologyProjection.Build` and topology serialization. The provider is explicitly empty, not the shared discovery provider. Every real 64/128/256/64 cap remains in force. `topology_publisher_shape` uses no access input, like the current status publisher. `topology_access_seam` deliberately supplies synthetic access evidence to the public Core seam; that does not imply a deployed switch/AP collector exists. Policy registrations exceed the display cap in the larger fixtures to measure losses. The actual canonical-policy byte-budget audit is separate: these fixtures with 10/50/100 registrations pass, while 250/500/1000 fail the unchanged 49152-byte policy budget. Those larger cases are direct method stress inputs, not admissible production configurations. The supplementary audit ran on December 5; preserved timing data ran on December 1. Audit mode uses separate timing filenames and does not replace measurement samples.

`IndexedIdentity` is a benchmark-only normalized-MAC policy index, retaining hostname/manual-name/conflict/incomplete-evidence semantics. Sixty fixture comparisons and seven adversarial comparisons serialize its entire output against the real projector. Its cached policy index must be rebuilt per instance/revision/registration change in any later implementation. These tests are not proof of complete production equivalence or thread-safe publication.

`graph_bench.py` implements an extended typed evidence model with an independent slow oracle, conflict withholding, TTL, reverse indexes and an incremental prototype. BFS/iterative DFS/Union-Find compute **undirected connectivity**, not directed cycle detection, evidence quality or identity. Parallel evidence is retained while adjacency deduplicates neighbors. Mutation tests cover changing source groups, expiry tombstones, bridge deletion and duplicate support. Full rebuild and delta measurements share the same Python model; do not compare their absolute times with C# as a runtime language competition. Delta input calculation, publication/serialization and reader synchronization are outside `delta_apply`. Empty index keys and expiry tombstones lack production compaction and make the prototype unsuitable for deployment.

The actual Monitor validator and grid-position function are imported without GTK. The exact signature expression is extracted from `TopologyView.render` using Python AST, not copied/reinterpreted. GTK widget creation and Cairo drawing remain unmeasured. An expected current Core network-cap defect is preserved as a rejected fixture, not hidden as a successful rendered topology. No P4/B visual implementation is present. Stable slots are a coordinate-only research experiment; the current replacement IDs happen to occupy the same lexical slots, so the recorded churn case does not demonstrate a visual-stability advantage.

`dns_bench.py` compares deterministic discrete-event admission models (drop-new, 32-slot queue with 20 ms expiry, illustrative 64-slot kernel queue) and real coroutine scheduling against a synthetic sleep service. Models do not execute the Engine hot path or an upstream socket. The assumed kernel depth is not an OS measurement. Coroutine queue trials intentionally have no queue deadline, to expose admission/latency cost; they are not identical to the expiring virtual queue. Idle TCP slots are connection-timeout events with zero upstream attempts, not failed DNS queries. Virtual service latency, model execution time and coroutine elapsed time are distinct fields. No discovery speed, DNS QPS/SLA, historical incident cause or production backpressure recommendation follows from model execution throughput.

Raw per-sample JSONL is published as deterministic gzip files preserving the original recording bytes; summaries, synthetic boundary results, environment and SHA256 manifest accompany them. The packager canonicalizes published JSON/JSONL line endings to LF without changing values. The scoped `.gitattributes` preserves published result bytes so Git checkout cannot invalidate their SHA256 manifest. .NET wall times/thread allocation exclude JSONL recording; `cpuBlockMs` includes it, heap/RSS are process context rather than per-call allocation. Python CPU covers the loop and timer/list overhead; traced net/peak comes from a separate call, not cumulative allocation. P99 is omitted below 200 samples. Samples in one process are not independent machines or confidence intervals. Existing product regression suites were not unnecessarily rerun; the new research tests, build and cross-language fixture checks are the relevant validation.

See [the investigation report](../../docs/P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md). Product changes, limit changes, production operations and P4/B/P5 implementation require separate authorization.
