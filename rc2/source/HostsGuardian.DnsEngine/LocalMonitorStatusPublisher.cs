using System.Text.Json;
using HostsGuardian.Core.Models;
namespace HostsGuardian.DnsEngine;

public sealed record MonitorEvent(DateTimeOffset AtUtc, string Level, string Component, string Message);
public sealed record LocalMonitorSnapshot(int SchemaVersion, DateTimeOffset EmittedAtUtc, int ProcessId,
    DateTimeOffset StartedAtUtc, DnsServiceStatus Status, MonitorEvent[] Events)
{
    public TopologySnapshot? Topology {get;init;}
    public ValidatorHealth? Validator {get;init;}
    public EngineDiagnosticsSnapshot? Diagnostics { get; init; }
    public OperationalEventBatch? OperationalEvents { get; init; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public ProjectionCompleteness? Completeness { get; init; }
}

/// <summary>Optional Engine-owned, read-only status file; independent of policy and management credentials.</summary>
public sealed class LocalMonitorStatusPublisher
{
    private readonly IEngineRuntimeStatus _status;
    private readonly string _path;
    private readonly Func<FullDnsPolicy>? _policy;
    private readonly Func<BindingRead>? _bindings;
    private readonly Func<ValidatorHealth>? _validator;
    private readonly DateTimeOffset _started = DateTimeOffset.UtcNow;
    public LocalMonitorStatusPublisher(IEngineRuntimeStatus status, string path,Func<FullDnsPolicy>? policy=null,Func<BindingRead>? bindings=null,Func<ValidatorHealth>? validator=null)
    {
        if (!Path.IsPathFullyQualified(path)) throw new ArgumentException("Monitor status path must be absolute");
        _status = status; _path = path; _policy=policy; _bindings=bindings; _validator=validator;
    }
    public void PublishOnce()
    {
        var directory = Path.GetDirectoryName(_path)!;
        if (!Directory.Exists(directory) || new DirectoryInfo(directory).LinkTarget != null || new FileInfo(_path).LinkTarget != null)
            throw new IOException("Monitor requires an owned, existing runtime directory");
        var runtime = _status as EngineRuntimeStatus;
        var pinnedPolicy = runtime?.PolicyForDiagnostics;
        var snapshot=new LocalMonitorSnapshot(1, DateTimeOffset.UtcNow, Environment.ProcessId,
            _started, _status.GetSnapshot(), EngineLog.RecentEvents()) {
                Validator = _validator?.Invoke(),
                Diagnostics = pinnedPolicy is null ? null : runtime?.Diagnostics?.Snapshot(pinnedPolicy),
                OperationalEvents = (_status as EngineRuntimeStatus)?.Diagnostics?.Health.Read()
            };
        if(_policy is not null && _bindings is not null && snapshot.Diagnostics?.Devices is {} devices)
        {
            string[] gateways=[];
            try{if(runtime?.IsolatedFixture!=true)gateways=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==System.Net.NetworkInformation.OperationalStatus.Up)
                .SelectMany(n=>n.GetIPProperties().GatewayAddresses).Select(g=>g.Address.ToString()).Take(8).ToArray();}catch(System.Net.NetworkInformation.NetworkInformationException){}
            var topology = HostsGuardian.Core.Services.TopologyProjection.Build(pinnedPolicy?.Policy ?? _policy(),devices.LanDevices,_bindings(),snapshot.EmittedAtUtc,gateways:gateways,resolvers:snapshot.Diagnostics?.Resolvers);
            var graph = topology.Completeness!; var source = devices.Completeness ?? new ProjectionCompleteness { InputTruncationExact = false };
            var complete = graph with { InputTruncated = SaturatingAdd(graph.InputTruncated,source.InputTruncated),
                InputTruncationExact = source.InputTruncationExact, StoreEvictions = source.StoreEvictions,
                RetainedHistory = Math.Max(graph.RetainedHistory,source.RetainedHistory) };
            snapshot=snapshot with { Topology=topology with { Completeness=complete }, Completeness=complete };
        }
        var bytes=SerializeBounded(snapshot);
        var temporary = Path.Combine(directory, ".monitor-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(temporary, options)) { stream.Write(bytes); stream.Flush(true); }
            File.Move(temporary, _path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
    public static byte[] SerializeBounded(LocalMonitorSnapshot snapshot)
    {
        snapshot = snapshot with { Completeness = snapshot.Completeness ?? snapshot.Topology?.Completeness ??
            new ProjectionCompleteness { WholeGraphUnavailable = snapshot.Topology is null,
                InputTruncationExact = false, Reason = snapshot.Topology is null ? "TopologyUnavailable" : "LegacyProjectionMetricsUnavailable" } };
        var options=new JsonSerializerOptions {PropertyNamingPolicy=JsonNamingPolicy.CamelCase};
        var bytes=JsonSerializer.SerializeToUtf8Bytes(snapshot,options);
        if(bytes.Length>131072 && snapshot.Topology is not null)
        {
            snapshot=snapshot with{Topology=null, Completeness=snapshot.Completeness with { WholeGraphUnavailable=true,Reason="StatusByteBudget" }};bytes=JsonSerializer.SerializeToUtf8Bytes(snapshot,options);
        }
        if(bytes.Length>131072 && snapshot.Diagnostics?.Devices is {} devices)
        {
            var compact=devices.LanDevices.Select(d=>d with {Evidence=d.Evidence.Take(1).ToArray(),EvidenceOmitted=SaturatingCount(d.EvidenceOmitted,Math.Max(0,d.Evidence.Length-1))}).ToArray();
            var evidenceCut = devices.LanDevices.Sum(d => (long)Math.Max(0,d.Evidence.Length-1));
            do
            {
                var source = devices.Completeness ?? new ProjectionCompleteness { InputTruncationExact=false };
                snapshot=snapshot with {Diagnostics=snapshot.Diagnostics with {Devices=devices with {
                    LanDevices=compact,OmittedLanDevices=SaturatingCount(devices.OmittedLanDevices,devices.LanDevices.Length-compact.Length),
                    Completeness=source with { OmittedNodes=SaturatingCount(source.OmittedNodes,devices.LanDevices.Length-compact.Length),
                        EvidenceOmitted=SaturatingAdd(source.EvidenceOmitted,evidenceCut),Reason="StatusByteBudget" } }},
                    Completeness=snapshot.Completeness with { EvidenceOmitted=SaturatingAdd(devices.Completeness?.EvidenceOmitted ?? 0,evidenceCut) } };
                bytes=JsonSerializer.SerializeToUtf8Bytes(snapshot,options);
                if(bytes.Length<=131072 || compact.Length==0)break;
                compact=compact.Take(compact.Length-1).ToArray();
            }while(true);
        }
        if(bytes.Length>131072)throw new IOException("Monitor snapshot exceeds limit");
        return bytes;
    }
    private static long SaturatingAdd(long value,long delta) => delta>long.MaxValue-value ? long.MaxValue : value+delta;
    private static int SaturatingCount(int value,int delta) => (int)Math.Min(int.MaxValue,(long)value+delta);
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        var reported = false;
        do
        {
            try { PublishOnce(); reported = false; }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                if (!reported) EngineLog.Warning("Monitor", "Local status unavailable; Engine remains independent");
                reported = true;
            }
            try { if (!await timer.WaitForNextTickAsync(cancellationToken)) break; }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
        } while (!cancellationToken.IsCancellationRequested);
    }
}
