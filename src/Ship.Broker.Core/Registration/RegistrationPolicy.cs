using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Settings;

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
///   "VerifyRecoveryEmail": "Required",
///   "MaxPerHour": 10
/// }
/// </code>
/// </example>
[SettingsSection("Self-registration", Description = "Let people create their own accounts, and choose where those accounts go.", Order = 30)]
public sealed partial class RegistrationPolicy : IValidatableObject
{
    public const string SectionName = "Registration";

    /// <summary>The description new accounts get while they wait for an administrator.</summary>
    public const string PendingApprovalDescription = "Pending approval (SHIP self-registration)";

    /// <summary>Turns self-registration on. Default: off.</summary>
    [Display(Name = "Let people create accounts", Description = "Shows Create an account on the sign-in page. It also needs the OU and the domain below.", Order = 10)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished name of the OU new accounts are created in, for example <c>OU=Registered,DC=example,DC=com</c>.
    /// Default: none (registration stays off until it's set).
    /// </summary>
    [Display(Name = "Create accounts in", Description = "The OU new accounts go in. Create it first; nothing else in the directory is touched.", Order = 20)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(512)]
    public string? CreateIn { get; set; }

    /// <summary>
    /// The domain part of new logins and email addresses, for example <c>example.com</c>. Default: none (registration stays
    /// off until it's set).
    /// </summary>
    [Display(Name = "Sign-in domain", Description = "The part after the @ in new usernames and email addresses, for example example.com.", Order = 30)]
    [MaxLength(253)]
    public string? UpnSuffix { get; set; }

    /// <summary>Leaves new accounts disabled until an administrator enables them. Default: off.</summary>
    [Display(Name = "Approve new accounts first", Description = "New accounts stay disabled until an administrator approves them on the console's Pending accounts page.", Order = 40)]
    public bool RequireApproval { get; set; }

    /// <summary>Addresses told when an account is waiting for approval. Needs mail. Default: none.</summary>
    [Display(Name = "Tell these addresses when one is waiting", Description = "Admins' email addresses. Needs mail, set up under Mail; the link needs Notifications' portal address.", Order = 41)]
    [MaxLength(20)]
    public IReadOnlyList<string> NotifyAddresses { get; set; } = [];

    /// <summary>
    /// Whether the recovery email has to be confirmed with a code emailed to it before the account is created. Needs mail.
    /// Default: <c>Off</c>.
    /// </summary>
    [Display(Name = "Confirm the recovery email", Description = "Emails a code to the address people enter, and creates the account only once the code is entered. Needs mail, set up under Mail.", Order = 45)]
    public VerificationMode VerifyRecoveryEmail { get; set; } = VerificationMode.Off;

    /// <summary>New accounts the broker creates per hour, across all registrants. Default: 10.</summary>
    [Display(Name = "New accounts per hour", Description = "For everyone together. The portal also limits attempts per visitor.", Order = 50)]
    [Range(1, 100_000)]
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

    /// <summary>For the Settings area: the OU and domain must be usable when set, and set when registration is on.</summary>
    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(CreateIn) && !DistinguishedNamePattern().IsMatch(CreateIn.Trim()))
        {
            yield return new ValidationResult("Enter the distinguished name of an OU, for example OU=Registered,DC=example,DC=com.", [nameof(CreateIn)]);
        }
        else if (Enabled && string.IsNullOrWhiteSpace(CreateIn))
        {
            yield return new ValidationResult("Choose the OU new accounts go in, or turn registration off.", [nameof(CreateIn)]);
        }

        if (!string.IsNullOrWhiteSpace(UpnSuffix) && !HostNamePattern().IsMatch(NormalizedUpnSuffix))
        {
            yield return new ValidationResult("Enter a domain name, for example example.com.", [nameof(UpnSuffix)]);
        }
        else if (Enabled && string.IsNullOrWhiteSpace(UpnSuffix))
        {
            yield return new ValidationResult("Enter the domain for new usernames, or turn registration off.", [nameof(UpnSuffix)]);
        }
    }

    [GeneratedRegex(@"^(OU|CN)=[^\x00-\x1f]+,DC=[^\x00-\x1f]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DistinguishedNamePattern();

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex HostNamePattern();
}
