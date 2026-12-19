using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// The <c>SecureAccount</c> section of the broker policy (<c>policy.json</c> on the DC): the "Wasn't me" links in security
/// emails. A link signs the account out of SHIP everywhere and tells the person to change their password.
/// </summary>
/// <example>
/// <code>
/// "SecureAccount": {
///   "Enabled": true,
///   "PortalAddress": "https://passwords.example.com",
///   "LinkLifetime": "7.00:00:00"
/// }
/// </code>
/// </example>
[SettingsSection("Wasn't me links", Description = "A link in security emails (password reset, recovery email changed) that signs the account out of SHIP everywhere when someone didn't make the change.", Order = 48)]
public sealed class SecureAccountPolicy : IValidatableObject
{
    public const string SectionName = "SecureAccount";

    /// <summary>Whether security emails carry a link and links can be used. Default: on.</summary>
    [Display(Name = "Add a \"Wasn't me\" link to security emails", Description = "Needs the portal's address. Turning it off also stops links already sent from working.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// The address people use to reach SHIP, for the link. Needs https (http only for this computer). Default: none, so
    /// emails have no link.
    /// </summary>
    [Display(Name = "Portal address", Description = "The address people use to reach SHIP, for example https://passwords.example.com. Leave it empty for emails without a link.", Order = 20)]
    [MaxLength(200)]
    public string? PortalAddress { get; set; }

    /// <summary>How long a link works after the email was sent. Each link works once. Default: 7 days.</summary>
    [Display(Name = "Links work for", Description = "After the email was sent. Each link works once.", Order = 30)]
    [Range(typeof(TimeSpan), "01:00:00", "30.00:00:00", ErrorMessage = "Choose between 1 hour and 30 days.")]
    public TimeSpan LinkLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>The portal's address as a base for links, or null when it isn't set or can't be used.</summary>
    public Uri? PortalBase => Parse(PortalAddress, out _);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(PortalAddress) && Parse(PortalAddress, out var problem) is null)
        {
            yield return new ValidationResult(problem, [nameof(PortalAddress)]);
        }
    }

    internal static Uri? Parse(string? text, out string problem)
    {
        problem = "Enter the address people use to reach SHIP, for example https://passwords.example.com.";
        if (string.IsNullOrWhiteSpace(text) || !Uri.TryCreate(text.Trim(), UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0)
        {
            problem = "Use just the address, without a user name, ? or #.";
            return null;
        }

        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        {
            problem = "Use an https address, so the links in emails can be trusted.";
            return null;
        }

        var path = uri.AbsolutePath.TrimEnd('/');
        return new Uri($"{uri.Scheme}://{uri.Authority}{path}/", UriKind.Absolute);
    }
}
