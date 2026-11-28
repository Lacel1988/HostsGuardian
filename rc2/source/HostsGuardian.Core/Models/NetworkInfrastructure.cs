namespace HostsGuardian.Core.Models;

public sealed record InfrastructureHostname(string Address, string Interface, string Router, string Hostname,
    DateTimeOffset ObservedAtUtc, uint DnsTtlSeconds, DateTimeOffset DisplayUntilUtc)
{
    public bool IsCurrent(DateTimeOffset now) => ObservedAtUtc <= now &&
        now < ObservedAtUtc.AddSeconds(Math.Min(DnsTtlSeconds, 60u)) && now < DisplayUntilUtc;
}

public sealed record InfrastructureEvidence(string Role, string Source, string Value, DateTimeOffset ObservedAtUtc,
    DateTimeOffset? ExpiresAtUtc = null, string Kind = "");

public sealed record InfrastructureCapability(string Operation, string State, DateTimeOffset? LastSuccessUtc);

public sealed record InfrastructureNode(string Address, string Interface, InfrastructureEvidence[] Evidence,
    InfrastructureCapability[] Capabilities);

public sealed record InfrastructureSnapshot(DateTimeOffset ObservedAtUtc, InfrastructureNode[] Nodes)
{
    public string[] SharedDnsSources { get; init; } = [];
    public string DiscoveryState { get; init; } = "";
}
