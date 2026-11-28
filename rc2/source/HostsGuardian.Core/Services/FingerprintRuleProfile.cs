namespace HostsGuardian.Core.Services;

/// <summary>Reviewed local configuration. No user correction writes these weights.</summary>
public sealed record FingerprintRuleProfile(string Version, int NameWeight, int RoleWeight,
    int MediumThreshold, int HighThreshold)
{
    public static FingerprintRuleProfile Default { get; } = new("hybrid-v3.0", 1, 2, 2, 4);
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Version) || Version.Length > 64 || Version.Any(char.IsControl) ||
            NameWeight < 1 || RoleWeight <= NameWeight || RoleWeight > 100 ||
            MediumThreshold <= NameWeight || MediumThreshold > RoleWeight ||
            HighThreshold <= RoleWeight || HighThreshold > 2 * RoleWeight)
            throw new ArgumentException("Invalid fingerprint rule profile");
    }
}
