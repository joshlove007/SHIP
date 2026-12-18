using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// The <c>EntraSignIn</c> section of the broker policy (<c>policy.json</c> on the DC): whether people may sign in with
/// their Microsoft Entra ID account, which app registration and tenant to trust, and how an Entra account is matched to an
/// AD account.
/// </summary>
/// <example>
/// <code>
/// "EntraSignIn": {
///   "Enabled": true,
///   "TenantId": "00000000-0000-0000-0000-000000000000",
///   "ClientId": "11111111-1111-1111-1111-111111111111",
///   "AccountMatching": "OnPremisesSid",
///   "AllowedGroups": [],
///   "RequireMfa": false
/// }
/// </code>
/// </example>
[SettingsSection("Sign in with Microsoft",
    Description = "Let people sign in with their Microsoft Entra ID account. The broker checks every sign-in token itself and matches it to an AD account.",
    Order = 15)]
public sealed class EntraSignInPolicy
{
    public const string SectionName = "EntraSignIn";

    private const string GuidPattern = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";

    /// <summary>Turns Entra sign-in on. It also needs <see cref="TenantId"/> and <see cref="ClientId"/>. Default: off.</summary>
    [Display(Name = "Allow sign in with Microsoft", Description = "Shows a \"Sign in with Microsoft\" button on the sign-in page.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>
    /// The directory (tenant) ID of your Entra tenant, a GUID. Only tokens issued by this tenant are accepted. Default: none
    /// (Entra sign-in stays off until it's set).
    /// </summary>
    [Display(Name = "Directory (tenant) ID", Description = "From the app registration's overview page in the Entra admin center.", GroupName = "App registration", Order = 10)]
    [RegularExpression(GuidPattern, ErrorMessage = "Enter the tenant ID as a GUID, for example 00000000-0000-0000-0000-000000000000.")]
    public string? TenantId { get; set; }

    /// <summary>
    /// The application (client) ID of SHIP's app registration, a GUID. Only tokens issued to this app are accepted.
    /// Default: none (Entra sign-in stays off until it's set).
    /// </summary>
    [Display(Name = "Application (client) ID", Description = "From the app registration's overview page in the Entra admin center.", GroupName = "App registration", Order = 11)]
    [RegularExpression(GuidPattern, ErrorMessage = "Enter the client ID as a GUID, for example 00000000-0000-0000-0000-000000000000.")]
    public string? ClientId { get; set; }

    /// <summary>How an Entra account is matched to an AD account. Default: <see cref="EntraAccountMatching.OnPremisesSid"/>.</summary>
    [Display(Name = "Match accounts by", Description = "The on-premises SID (synced by Entra Connect) is the safest. Matching by user principal name is a fallback for tokens without it.", GroupName = "Accounts", Order = 20)]
    public EntraAccountMatching AccountMatching { get; set; } = EntraAccountMatching.OnPremisesSid;

    /// <summary>
    /// AD groups (sAMAccountName or distinguished name) whose members may sign in with Entra, nested membership included.
    /// Default: <c>[]</c> (everyone who can sign in with a password).
    /// </summary>
    [Display(Name = "Only members of these groups", Description = "Leave empty to let everyone who can sign in with a password also sign in with Microsoft.", GroupName = "Accounts", Order = 21)]
    [SettingEditor(SettingEditor.Group)]
    public IReadOnlyList<string> AllowedGroups { get; set; } = [];

    /// <summary>
    /// Only accepts sign-ins where Entra says multifactor authentication was used (the token's <c>amr</c> claim contains
    /// <c>mfa</c>). Needs the <c>amr</c> optional claim on the app registration. Default: off.
    /// </summary>
    [Display(Name = "Require multifactor authentication", Description = "Needs the amr optional claim on the app registration.", GroupName = "Accounts", Order = 22)]
    public bool RequireMfa { get; set; }

    /// <summary>True when Entra sign-in is turned on and configured well enough to use.</summary>
    public bool IsAvailable => Enabled && ConfigurationProblem is null;

    /// <summary>The tenant ID in lowercase, as it appears in the token's issuer.</summary>
    public string NormalizedTenantId => (TenantId ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>The client ID in lowercase, as it appears in the token's audience.</summary>
    public string NormalizedClientId => (ClientId ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>What's wrong with the settings, or null when they can be used.</summary>
    public string? ConfigurationProblem =>
        !Guid.TryParseExact(NormalizedTenantId, "D", out _)
            ? "TenantId must be the directory (tenant) ID, a GUID"
            : !Guid.TryParseExact(NormalizedClientId, "D", out _)
                ? "ClientId must be the application (client) ID, a GUID"
                : !Enum.IsDefined(AccountMatching)
                    ? "AccountMatching must be OnPremisesSid, OnPremisesSidOrUserPrincipalName or UserPrincipalName"
                    : null;
}
