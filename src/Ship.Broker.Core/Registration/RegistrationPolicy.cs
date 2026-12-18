using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Registration;

/// <summary>The <c>Registration</c> section of the broker policy (<c>policy.json</c> on the DC).</summary>
public sealed partial class RegistrationPolicy
{
    public const string SectionName = "Registration";

    /// <summary>The description new accounts get while they wait for an administrator.</summary>
    public const string PendingApprovalDescription = "Pending approval (SHIP self-registration)";

    /// <summary>Off unless the administrator turns it on.</summary>
    public bool Enabled { get; set; }

    /// <summary>Distinguished name of the OU new accounts are created in, for example <c>OU=Registered,DC=example,DC=com</c>.</summary>
    public string? CreateIn { get; set; }

    /// <summary>The domain part of new logins and email addresses, for example <c>example.com</c>.</summary>
    public string? UpnSuffix { get; set; }

    /// <summary>Leave new accounts disabled until an administrator enables them.</summary>
    public bool RequireApproval { get; set; }

    /// <summary>New accounts the broker creates per hour, across all registrants.</summary>
    public int MaxPerHour { get; set; } = 10;

    /// <summary>True when registration is turned on and configured well enough to use.</summary>
    public bool IsAvailable => Enabled && ConfigurationProblem is null;

    /// <summary>The suffix without a leading @, in lowercase.</summary>
    public string NormalizedUpnSuffix => (UpnSuffix ?? string.Empty).Trim().TrimStart('@').ToLowerInvariant();

    /// <summary>What's wrong with the settings, or null when they can be used.</summary>
    public string? ConfigurationProblem =>
        string.IsNullOrWhiteSpace(CreateIn) || !DistinguishedNamePattern().IsMatch(CreateIn.Trim())
            ? "CreateIn must be the distinguished name of an OU, for example OU=Registered,DC=example,DC=com"
            : !HostNamePattern().IsMatch(NormalizedUpnSuffix)
                ? "UpnSuffix must be a domain name, for example example.com"
                : MaxPerHour < 1
                    ? "MaxPerHour must be at least 1"
                    : null;

    [GeneratedRegex(@"^(OU|CN)=[^\x00-\x1f]+,DC=[^\x00-\x1f]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DistinguishedNamePattern();

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex HostNamePattern();
}
