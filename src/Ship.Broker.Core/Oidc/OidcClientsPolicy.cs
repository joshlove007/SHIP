using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// The <c>OidcClients</c> section of the broker policy (<c>policy.json</c> on the DC): SHIP as an OpenID Connect provider for
/// other apps. The issuer it signs for and how its signing key is rotated (the apps themselves come in the next step of
/// this work). Kept here rather than on the portal, so a compromised portal can't change it. Broker mode only: in direct
/// LDAP mode the issuer can't be set.
/// </summary>
/// <example>
/// <code>
/// "OidcClients": {
///   "Issuer": "https://ship.example.com",
///   "KeyAnnouncePeriod": "7.00:00:00",
///   "RetiredKeyPeriod": "1.00:00:00"
/// }
/// </code>
/// </example>
[SettingsSection("Apps (sign in with SHIP)", Description = "SHIP as a sign-in provider (OpenID Connect) for your other apps, and its signing key. Core only: sign-in itself arrives in a later release.", Order = 26)]
public sealed class OidcClientsPolicy : IValidatableObject
{
    public const string SectionName = "OidcClients";

    /// <summary>
    /// SHIP's address as apps know it, exactly the portal's <c>Ship__Hosting__PublicUrl</c> (for example
    /// <c>https://ship.example.com</c>): https, lowercase, nothing after the host name. The broker signs for this issuer only.
    /// Default: none, which leaves the provider off.
    /// </summary>
    [Display(Name = "Issuer", Description = "SHIP's public address, exactly as Ship__Hosting__PublicUrl, for example https://ship.example.com. The provider stays off until it's set.", Order = 1)]
    [StringLength(OidcUris.MaxLength)]
    public string? Issuer { get; set; }

    /// <summary>
    /// How long an announced signing key is published before Switch now is allowed, so apps that pin keys can add it first.
    /// Default: 7 days.
    /// </summary>
    [Display(Name = "Announce a new key for", Description = "After Prepare next key, how long SHIP waits before Switch now is allowed, so apps can pin the new key.", GroupName = "Signing key", Order = 3)]
    [Range(typeof(TimeSpan), "00:01:00", "90.00:00:00", ErrorMessage = "Choose between 1 minute and 90 days.")]
    public TimeSpan KeyAnnouncePeriod { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a replaced signing key stays published, so tokens it signed can still be checked: at least the longest-lived
    /// token's lifetime. Default: 24 hours.
    /// </summary>
    [Display(Name = "Keep a replaced key for", Description = "After Switch now, how long the old key stays published so tokens it signed can still be checked.", GroupName = "Signing key", Order = 4)]
    [Range(typeof(TimeSpan), "01:00:00", "30.00:00:00", ErrorMessage = "Choose between 1 hour and 30 days.")]
    public TimeSpan RetiredKeyPeriod { get; set; } = TimeSpan.FromHours(24);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Issuer is not null && OidcUris.IssuerProblem(Issuer) is { } issuer)
        {
            yield return new ValidationResult(issuer, [nameof(Issuer)]);
        }
    }
}
