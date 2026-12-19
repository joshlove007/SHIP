using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Core.Mail;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// The <c>MailTemplates</c> section of the broker policy (<c>policy.json</c> on the DC): the wording of the emails SHIP sends,
/// for the ones an admin changed. Everything else uses SHIP's own wording (<see cref="MailTemplates"/>). Only the text
/// changes: SHIP keeps its layout, fills in the placeholders and encodes them for the HTML version.
/// </summary>
/// <example>
/// <code>
/// "MailTemplates": {
///   "PortalAddress": "https://ship.example.com",
///   "Templates": [
///     { "Mail": "RecoveryCode", "Subject": "Your Example Co. reset code",
///       "Body": "Hi {DisplayName},\n\nHere's your code:\n\n{Code}\n\nIt expires in {ExpiresIn}. Reset at {PortalAddress}." }
///   ]
/// }
/// </code>
/// </example>
[SettingsSection("Emails", Description = "The wording of the emails SHIP sends: codes, notices and reminders.", Order = 91)]
public sealed class MailTemplatesPolicy : IValidatableObject
{
    public const string SectionName = MailTemplates.SectionName;

    /// <summary>The address people use to reach SHIP, for <c>{PortalAddress}</c>. Default: none.</summary>
    [Display(Name = "Portal address", Description = "The address people use to reach SHIP, for example https://ship.example.com. Emails can include it as {PortalAddress}.", Order = 10)]
    [MaxLength(200)]
    public string? PortalAddress { get; set; }

    /// <summary>The emails whose wording was changed, at most one entry per email. Default: none (SHIP's own wording).</summary>
    [Display(Name = "Changed emails", Description = "Emails that aren't listed use SHIP's own wording.", Order = 20)]
    [MaxLength(50)]
    public IReadOnlyList<MailTemplateOverride> Templates { get; set; } = [];

    /// <summary>The changed wording of <paramref name="kind"/>, or null when it uses SHIP's own.</summary>
    public MailTemplateOverride? Find(MailTemplateKind kind) => Templates.FirstOrDefault(template => template?.Mail == kind);

    /// <summary>The portal address, or null when none is set.</summary>
    public string? EffectivePortalAddress => string.IsNullOrWhiteSpace(PortalAddress) ? null : PortalAddress.Trim();

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (EffectivePortalAddress is { } address && !IsPortalAddress(address))
        {
            yield return new ValidationResult("Enter an address like https://ship.example.com, starting with https:// or http://.", [nameof(PortalAddress)]);
        }

        var seen = new HashSet<MailTemplateKind>();
        for (var i = 0; i < Templates.Count; i++)
        {
            if (Templates[i] is not { } template)
            {
                continue;
            }

            if (!seen.Add(template.Mail))
            {
                yield return new ValidationResult("This email is listed more than once. Keep one entry for it.", [$"{nameof(Templates)}[{i}].{nameof(MailTemplateOverride.Mail)}"]);
            }

            if (EffectivePortalAddress is null)
            {
                foreach (var (field, text) in new[] { (nameof(MailTemplateOverride.Subject), template.Subject), (nameof(MailTemplateOverride.Body), template.Body) })
                {
                    if (MailTemplateText.PlaceholdersIn(text).Contains(MailTemplates.PortalAddress, StringComparer.Ordinal))
                    {
                        yield return new ValidationResult("{PortalAddress} needs the portal address set above.", [$"{nameof(Templates)}[{i}].{field}"]);
                    }
                }
            }
        }
    }

    /// <summary>An absolute http(s) address without a user name, query or fragment.</summary>
    public static bool IsPortalAddress(string address) =>
        !address.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) &&
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme is "https" or "http" && uri.UserInfo.Length == 0 &&
        uri.Query.Length == 0 && uri.Fragment.Length == 0 && !string.IsNullOrEmpty(uri.Host);
}
