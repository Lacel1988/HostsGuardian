namespace HostsGuardian.Core.Models;

/// <summary>Optional v1 diagnostic extension. Lifetime input/eviction counters; current snapshot omissions/history.</summary>
public sealed record ProjectionCompleteness
{
    public int SchemaVersion { get; init; } = 1;
    public long InputTruncated { get; init; }
    public bool InputTruncationExact { get; init; } = true;
    public long StoreEvictions { get; init; }
    public int OmittedNodes { get; init; }
    public int OmittedLinks { get; init; }
    public int OmittedNetworks { get; init; }
    public long EvidenceOmitted { get; init; }
    public int RetainedHistory { get; init; }
    public bool WholeGraphUnavailable { get; init; }
    public string Reason { get; init; } = "Bounded observation; coverage remains unconfirmed";
}
