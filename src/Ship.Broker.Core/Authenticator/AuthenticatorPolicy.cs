using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Ship.Broker.Core.Settings;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// The <c>Authenticator</c> section of the broker policy (<c>policy.json</c> on the DC): authenticator apps (TOTP) for signing
/// in and for password recovery, and where their secrets are kept. Recovery profiles (<see cref="Recovery.RecoveryPolicy"/>)
/// decide who may use one to reset a forgotten password.
/// </summary>
/// <example>
/// <code>
/// "Authenticator": {
///   "Enabled": true,
///   "SignIn": "RequiredForAdmins",
///   "EnrollmentDeadline": "2027-03-31",
///   "Storage": "BrokerFiles"
/// }
/// </code>
/// </example>
[SettingsSection("Authenticator app", Description = "Codes from an authenticator app on the user's phone, for signing in and for resetting a forgotten password.", Order = 42)]
public sealed class AuthenticatorPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "Authenticator";

    /// <summary>The name PWM uses, so authenticators people set up in PWM keep working.</summary>
    public const string DefaultAttribute = "pwmOtpSecret";

    public const string DeadlineFormat = "yyyy-MM-dd";

    /// <summary>Lets users set up an authenticator app in My profile, and turns on everything below. Default: off.</summary>
    [Display(Name = "Let users set up an authenticator app", Description = "In My profile. Recovery profiles decide who may also use it to reset a password.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>Who signing in asks for a code. Default: everyone who has set one up.</summary>
    [Display(Name = "Ask for a code when signing in", Description = "Admins are members of the admin group and protected accounts (such as members of Domain Admins).", GroupName = "Signing in", Order = 10)]
    public AuthenticatorSignIn SignIn { get; set; } = AuthenticatorSignIn.Optional;

    /// <summary>
    /// Whether signing in offers a second factor at all: apps on, and asked for at sign-in. Passkeys are a second step only
    /// where sign-in asks for a code (SignInSecondStep), so they're covered by the same test.
    /// </summary>
    public bool OffersSecondFactor => Enabled && SignIn != AuthenticatorSignIn.Off;

    /// <summary>
    /// When an authenticator is required: until the end of this day (UTC, written yyyy-MM-dd), people who haven't set one up
    /// still sign in with their password alone and are reminded to set one up. From then on they set it up while signing
    /// in. Default: none, so they set it up at their next sign-in.
    /// </summary>
    [Display(Name = "Set-up deadline", Description = "Until the end of this day (UTC, as 2027-03-31), people without one sign in without it and are reminded. After it, they set one up while signing in. Leave it empty to ask at the next sign-in.", GroupName = "Signing in", Order = 11)]
    [RegularExpression(@"^\s*(\d{4}-\d{2}-\d{2})?\s*$", ErrorMessage = "Write the date as 2027-03-31.")]
    [MaxLength(20)]
    public string? EnrollmentDeadline { get; set; }

    /// <summary>Doesn't ask again after a Microsoft sign-in whose token shows multifactor authentication (amr contains mfa). Default: on.</summary>
    [Display(Name = "Trust Microsoft's multifactor sign-in", Description = "Skips the code after Sign in with Microsoft when Microsoft already asked for a second factor.", GroupName = "Signing in", Order = 12)]
    public bool TrustEntraMfa { get; set; } = true;

    /// <summary>Setting up, removing, and new recovery codes need a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in needed for changes", Description = "Setting up, removing and new recovery codes need a confirm at most this old. Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", GroupName = "Signing in", Order = 13)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan SaveMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => SaveMaxSignInAge; set => SaveMaxSignInAge = value; }

    /// <summary>The name the app shows next to the codes. Default: SHIP.</summary>
    [Display(Name = "Name shown in the app", GroupName = "Signing in", Order = 14)]
    [Required]
    [MaxLength(40)]
    [RegularExpression(@"^[^:]+$", ErrorMessage = "The name can't contain a colon.")]
    public string Issuer { get; set; } = "SHIP";

    /// <summary>One-time recovery codes created with each authenticator, for when the phone is lost. Default: 10.</summary>
    [Display(Name = "Recovery codes", Description = "One-time codes for when the phone isn't at hand. 0 turns them off.", GroupName = "Signing in", Order = 15)]
    [Range(0, 20)]
    public int RecoveryCodes { get; set; } = 10;

    /// <summary>Wrong codes per account before codes are refused for <see cref="LockoutDuration"/>. Sign-in and recovery count separately. Default: 5.</summary>
    [Display(Name = "Wrong codes before a pause", Description = "Counted separately for signing in and for password recovery.", GroupName = "Protection", Order = 20)]
    [Range(1, 20)]
    public int MaxWrongCodes { get; set; } = 5;

    /// <summary>How long codes are refused after too many wrong ones. Default: 15 minutes.</summary>
    [Display(Name = "Pause after too many wrong codes", GroupName = "Protection", Order = 21)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan LockoutDuration { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Where secrets are kept. Default: <see cref="AuthenticatorStorage.BrokerFiles"/>.</summary>
    [Display(Name = "Where authenticators are stored", Description = "Encrypted files SHIP keeps (on the domain controller, or in direct LDAP mode in the portal's key folder), or an attribute on the user (encrypted unless PWM's format is on; not in direct LDAP mode).", GroupName = "Storage", Order = 30)]
    public AuthenticatorStorage Storage { get; set; } = AuthenticatorStorage.BrokerFiles;

    /// <summary>
    /// The attribute for <see cref="AuthenticatorStorage.DirectoryAttribute"/>. Users must not be able to write it themselves;
    /// the broker writes it on their own entry. Default: <c>pwmOtpSecret</c>.
    /// </summary>
    [Display(Name = "Attribute", Description = "Mark it confidential in the schema, and don't let users write it themselves: the broker writes it for them. Sign-in is refused for anyone who can.", GroupName = "Storage", Order = 31)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [Required]
    [RegularExpression("^[A-Za-z][A-Za-z0-9-]{0,63}$")]
    public string Attribute { get; set; } = DefaultAttribute;

    /// <summary>
    /// Writes the attribute in PWM's own format (its JSON, with the secret readable to anyone who can read the attribute), so
    /// PWM can still use authenticators set up in SHIP. Only with <see cref="AuthenticatorStorage.DirectoryAttribute"/>.
    /// Default: off (SHIP still reads PWM's format either way).
    /// </summary>
    [Display(Name = "Write PWM's format", Description = "Lets PWM keep using authenticators set up here, but the secret is then stored unencrypted. SHIP reads PWM's format either way.", GroupName = "Storage", Order = 32)]
    public bool PwmFormat { get; set; }

    /// <summary>The end of the set-up deadline day, or null when there's no deadline (or it can't be read).</summary>
    public DateTimeOffset? Deadline =>
        DateOnly.TryParseExact(EnrollmentDeadline?.Trim(), DeadlineFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)
            ? new DateTimeOffset(day.AddDays(1).ToDateTime(TimeOnly.MinValue), TimeSpan.Zero)
            : null;

    /// <summary>The attribute name, when it's one SHIP may send to the directory.</summary>
    public string? ValidAttribute =>
        Attribute?.Trim() is { Length: > 0 and <= 64 } name && char.IsAsciiLetter(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ? name : null;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(EnrollmentDeadline) && Deadline is null)
        {
            yield return new ValidationResult("That isn't a date. Write it as 2027-03-31.", [nameof(EnrollmentDeadline)]);
        }

        if (Attribute?.Trim() is { Length: > 0 } attribute && Admin.AdminPolicy.IsReservedFromSecrets(attribute))
        {
            yield return new ValidationResult(
                $"{attribute} can't hold authenticators: SHIP reads it to decide what's allowed, or it holds another secret (a password, LAPS, BitLocker or a key).",
                [nameof(Attribute)]);
        }

        if (PwmFormat && Storage != AuthenticatorStorage.DirectoryAttribute)
        {
            yield return new ValidationResult("PWM's format only applies when authenticators are stored in an attribute.", [nameof(PwmFormat)]);
        }
    }
}
