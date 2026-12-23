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
    Order = 25)]
public sealed class EntraSignInPolicy : IValidatableObject
{
    public const string SectionName = "EntraSignIn";

    private const string GuidPattern = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";

    /// <summary>Turns Entra sign-in on. It also needs <see cref="TenantId"/> and <see cref="ClientId"/>. Default: off.</summary>
    [Display(Name = "Allow sign in with Microsoft", Description = "Shows a \"Sign in with Microsoft\" button on the sign-in page.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Has SHIP try Microsoft without asking (<c>prompt=none</c>) before it shows a sign-in page or prompt. Default: off.
    /// </summary>
    [Display(Name = "Sign people in automatically", Description = "When someone is already signed in to Microsoft in their browser, sign them in to SHIP without the sign-in page. Otherwise they see the sign-in page as usual. Not after they sign out of SHIP.", GroupName = "General", Order = 2)]
    public bool SignInAutomatically { get; set; }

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

    /// <summary>
    /// How an Entra account is matched to an AD account. Matching by user principal name lets anyone who can create an Entra
    /// user with an AD account's UPN (a cloud-only user, for example) sign in as that account, so it needs
    /// <see cref="AllowedGroups"/> and never matches protected or SHIP admin accounts. Default:
    /// <see cref="EntraAccountMatching.OnPremisesSid"/>.
    /// </summary>
    [Display(Name = "Match accounts by",
        Description = "Keep the on-premises SID (synced by Entra Connect) unless you have to. Warning: matching by user principal name lets anyone who can create an Entra user with the same UPN as an AD account (for example a cloud-only user) sign in as that account. It needs \"Only members of these groups\" and never matches administrators.",
        GroupName = "Accounts", Order = 20)]
    public EntraAccountMatching AccountMatching { get; set; } = EntraAccountMatching.OnPremisesSid;

    /// <summary>
    /// AD groups (sAMAccountName or distinguished name) whose members may sign in with Entra, nested membership included.
    /// Required when <see cref="AccountMatching"/> can match by user principal name. Default: <c>[]</c> (everyone who can
    /// sign in with a password).
    /// </summary>
    [Display(Name = "Only members of these groups", Description = "Leave empty to let everyone who can sign in with a password also sign in with Microsoft. Required when accounts can be matched by user principal name.", GroupName = "Accounts", Order = 21)]
    [SettingEditor(SettingEditor.Group)]
    public IReadOnlyList<string> AllowedGroups { get; set; } = [];

    /// <summary>
    /// Only accepts sign-ins where Entra says multifactor authentication was used (the token's <c>amr</c> claim contains
    /// <c>mfa</c>). Needs <c>amr</c> in <c>optionalClaims.idToken</c> in the app registration's Manifest. Default: off.
    /// </summary>
    [Display(Name = "Require multifactor authentication", Description = "Needs amr in optionalClaims.idToken in the app registration's Manifest (Token configuration doesn't list it). Conditional Access is the better place to require MFA.", GroupName = "Accounts", Order = 22)]
    public bool RequireMfa { get; set; }

    /// <summary>True when Entra sign-in is turned on and configured well enough to use.</summary>
    public bool IsAvailable => Enabled && ConfigurationProblem is null;

    /// <summary>The tenant ID in lowercase, as it appears in the token's issuer.</summary>
    public string NormalizedTenantId => (TenantId ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>The client ID in lowercase, as it appears in the token's audience.</summary>
    public string NormalizedClientId => (ClientId ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>True when an account can be matched by its user principal name rather than only by its SID.</summary>
    public bool MatchesByName => AccountMatching != EntraAccountMatching.OnPremisesSid;

    public const string NameMatchingNeedsGroups =
        "AccountMatching by user principal name needs AllowedGroups, so a cloud-only Entra user can't take over an AD account that has the same name";

    /// <summary>What's wrong with the settings, or null when they can be used.</summary>
    public string? ConfigurationProblem =>
        !Guid.TryParseExact(NormalizedTenantId, "D", out _)
            ? "TenantId must be the directory (tenant) ID, a GUID"
            : !Guid.TryParseExact(NormalizedClientId, "D", out _)
                ? "ClientId must be the application (client) ID, a GUID"
                : !Enum.IsDefined(AccountMatching)
                    ? "AccountMatching must be OnPremisesSid, OnPremisesSidOrUserPrincipalName or UserPrincipalName"
                    : MatchesByName && !AllowedGroups.Any(group => !string.IsNullOrWhiteSpace(group))
                        ? NameMatchingNeedsGroups
                        : null;

    /// <summary>The rule that spans two settings, for the Settings area: matching by name needs <see cref="AllowedGroups"/>.</summary>
    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (MatchesByName && !AllowedGroups.Any(group => !string.IsNullOrWhiteSpace(group)))
        {
            yield return new ValidationResult(NameMatchingNeedsGroups + ".", [nameof(AccountMatching), nameof(AllowedGroups)]);
        }
    }
}
