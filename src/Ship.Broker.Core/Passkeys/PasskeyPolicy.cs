using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary>Passkeys (the <c>Passkeys</c> section of policy.json). Off until turned on with the site's address.</summary>
[SettingsSection("Passkeys", Description = "Let people add passkeys (a phone, computer or security key that checks who's holding it) in My profile.", Order = 14)]
public sealed class PasskeyPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "Passkeys";

    [Display(Name = "Allow passkeys", Order = 10)]
    public bool Enabled { get; set; }

    [Display(Name = "SHIP's address", Description = "The address people open SHIP at, such as https://id.example.com. A passkey only works on the host name it was made for: changing the host name later makes every existing passkey stop working, and people have to add them again.", Order = 20)]
    [MaxLength(253)]
    public string? SiteAddress { get; set; }

    [Display(Name = "Recent sign-in needed for changes", Description = "While Confirm it's you asks every time for people's own account security, adding and removing a passkey need a sign-in at most this old.", Order = 30)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan ChangeMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => ChangeMaxSignInAge; set => ChangeMaxSignInAge = value; }

    /// <summary>The site passkeys are for, or null while they're off or the address can't be used.</summary>
    public PasskeySite? Site => Enabled ? PasskeySite.TryParse(SiteAddress) : null;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if ((Enabled || !string.IsNullOrWhiteSpace(SiteAddress)) && PasskeySite.TryParse(SiteAddress) is null)
        {
            yield return new ValidationResult(
                "Use the https address people open SHIP at, with a host name (not an IP address) and nothing after it.", [nameof(SiteAddress)]);
        }
    }
}
