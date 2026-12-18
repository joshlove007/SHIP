using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// The <c>Registration</c> section of the broker policy (<c>policy.json</c> on the DC): whether people may create their own
/// accounts, and where those accounts go.
/// </summary>
/// <example>
/// <code>
/// "Registration": {
///   "Enabled": true,
///   "CreateIn": "OU=Registered,DC=example,DC=com",
///   "UpnSuffix": "example.com",
///   "RequireApproval": false,
///   "MaxPerHour": 10
/// }
/// </code>
/// </example>
public sealed partial class RegistrationPolicy
{
    public const string SectionName = "Registration";

    /// <summary>The description new accounts get while they wait for an administrator.</summary>
    public const string PendingApprovalDescription = "Pending approval (SHIP self-registration)";

    /// <summary>Turns self-registration on. Default: off.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished name of the OU new accounts are created in, for example <c>OU=Registered,DC=example,DC=com</c>.
    /// Default: none (registration stays off until it's set).
    /// </summary>
    public string? CreateIn { get; set; }

    /// <summary>
    /// The domain part of new logins and email addresses, for example <c>example.com</c>. Default: none (registration stays
    /// off until it's set).
    /// </summary>
    public string? UpnSuffix { get; set; }

    /// <summary>Leaves new accounts disabled until an administrator enables them. Default: off.</summary>
    public bool RequireApproval { get; set; }

    /// <summary>New accounts the broker creates per hour, across all registrants. Default: 10.</summary>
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
