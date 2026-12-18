using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// The <c>PasswordRules</c> section of the broker policy (<c>policy.json</c> on the DC): rules for new passwords on top of
/// the domain's own, wherever someone chooses one in SHIP (changing a password, a forgotten password, registration, and
/// admin resets as <see cref="AdminResets"/> says). Every rule is off until it's set.
/// </summary>
/// <example>
/// <code>
/// "PasswordRules": {
///   "MinimumLength": 12,
///   "RejectAccountNames": true,
///   "MaxCharacterRun": 3,
///   "MinimumStrength": "Fair",
///   "BannedWords": [ "contoso", "widgetpro" ],
///   "RejectSeasonsWithYears": true,
///   "BreachCheck": "Online",
///   "BreachThreshold": 1,
///   "BreachTimeout": "00:00:05",
///   "WhenBreachCheckFails": "Allow",
///   "AdminResets": "Warn"
/// }
/// </code>
/// </example>
[SettingsSection("Password rules", Description = "Rules for new passwords on top of the domain's own, wherever someone chooses one in SHIP: changing a password, a forgotten password, registration and admin resets.", Order = 35)]
public sealed class PasswordRulesPolicy : IValidatableObject
{
    public const string SectionName = "PasswordRules";

    public const int MaxBannedWords = 1000;
    public const int MaxBannedWordLength = 64;

    /// <summary>At least this many characters, when it's more than the domain asks for. Default: 0 (the domain's minimum only).</summary>
    [Display(Name = "Minimum length", Description = "Only counts when it's more than the domain's own minimum. 0 leaves it to the domain.", GroupName = "Rules", Order = 10)]
    [Range(0, 256)]
    public int MinimumLength { get; set; }

    /// <summary>
    /// Refuses passwords containing the username or a part of the person's name (given name, surname, display name; parts of
    /// at least 3 characters), also when written with look-alikes such as 0 for o. Default: off.
    /// </summary>
    [Display(Name = "Refuse names in passwords", Description = "The username, given name, surname and each part of the display name of 3 or more characters, also written with look-alikes like 0 for o or @ for a.", GroupName = "Rules", Order = 20)]
    public bool RejectAccountNames { get; set; }

    /// <summary>The longest run of repeated or consecutive characters allowed (aaaa, 1234, dcba). Default: 0 (off).</summary>
    [Display(Name = "Longest run of repeated or consecutive characters", Description = "For example 3 allows aaa and 123 but not aaaa or 1234. 0 turns it off.", GroupName = "Rules", Order = 30)]
    [Range(0, 20)]
    public int MaxCharacterRun { get; set; }

    /// <summary>The weakest password strength allowed, as the strength meter shows it. Default: off.</summary>
    [Display(Name = "Minimum strength", Description = "Everyone sees the strength meter as guidance. This makes the broker refuse weaker passwords too.", GroupName = "Rules", Order = 40)]
    public PasswordStrengthRequirement MinimumStrength { get; set; } = PasswordStrengthRequirement.Off;

    /// <summary>
    /// Words no password may contain, ignoring case and look-alikes (C0nt0s0 contains contoso): the organization's name,
    /// product names, the town. Spaces in a word are ignored. Default: none.
    /// </summary>
    [Display(Name = "Banned words", Description = "No password may contain these, ignoring case and look-alikes like 0 for o: your organization's name, products, the town. Each needs 3 or more letters.", GroupName = "Banned words", Order = 50)]
    [MaxLength(MaxBannedWords)]
    public IReadOnlyList<string> BannedWords { get; set; } = [];

    /// <summary>Refuses a season or month with a year, such as Summer2025 or january24. Default: off.</summary>
    [Display(Name = "Refuse seasons and months with a year", Description = "Like Summer2025, Winter-24 or 2026January.", GroupName = "Banned words", Order = 51)]
    public bool RejectSeasonsWithYears { get; set; }

    /// <summary>Whether and where new passwords are looked up among passwords from known data breaches. Default: off.</summary>
    [Display(Name = "Check for breached passwords", Description = "Online asks the Have I Been Pwned service with only the first 5 characters of the password's SHA-1 hash, never the password. Offline searches a hash file you downloaded.", GroupName = "Breached passwords", Order = 60)]
    public BreachCheckMode BreachCheck { get; set; } = BreachCheckMode.Off;

    /// <summary>Refuses a password seen in breaches at least this many times. Default: 1.</summary>
    [Display(Name = "Refuse after this many sightings", Description = "1 refuses any password seen in a breach.", GroupName = "Breached passwords", Order = 61)]
    [Range(1, 1_000_000)]
    public int BreachThreshold { get; set; } = 1;

    /// <summary>How long to wait for the online service. Default: 5 seconds.</summary>
    [Display(Name = "Wait for the online service", GroupName = "Breached passwords", Order = 62)]
    [Range(typeof(TimeSpan), "00:00:01", "00:01:00")]
    public TimeSpan BreachTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>What happens when the check can't be done (no answer, the file can't be read). Default: allow the password and log it.</summary>
    [Display(Name = "When the check can't be done", Description = "Allowing keeps passwords working while the service or file is unavailable; every miss is logged.", GroupName = "Breached passwords", Order = 63)]
    public BreachCheckFailure WhenBreachCheckFails { get; set; } = BreachCheckFailure.Allow;

    /// <summary>
    /// For <see cref="BreachCheckMode.Offline"/>: the full path of a SHA-1 hash file from the Have I Been Pwned downloader,
    /// either the single sorted file (HASH:COUNT lines) or the folder of 5-character prefix files. On the domain controller,
    /// or in the portal's container in direct LDAP mode. Default: none.
    /// </summary>
    [Display(Name = "Hash file", Description = "The full path of the sorted SHA-1 file (or folder of range files) from the Have I Been Pwned downloader, on the domain controller.", GroupName = "Breached passwords", Order = 64)]
    [MaxLength(1024)]
    public string? OfflineFile { get; set; }

    /// <summary>How the rules apply when an admin resets someone's password. Default: warn, and let the admin go ahead.</summary>
    [Display(Name = "Admin resets", Description = "Warning tells the admin what the password breaks and lets them use it anyway; the event log records it.", GroupName = "Admin resets", Order = 70)]
    public AdminResetRules AdminResets { get; set; } = AdminResetRules.Warn;

    /// <summary>True when any rule is on, so a new password needs checking.</summary>
    public bool HasRules =>
        MinimumLength > 0 || RejectAccountNames || MaxCharacterRun > 0 || MinimumStrength != PasswordStrengthRequirement.Off ||
        BannedWords.Count > 0 || RejectSeasonsWithYears || BreachCheck != BreachCheckMode.Off;

    /// <summary>The banned words as the checks compare them.</summary>
    public IEnumerable<string> NormalizedBannedWords => BannedWords.Select(PasswordWords.Normalize).OfType<string>();

    /// <summary>The rules as the portal's checklist shows them. The banned words themselves stay on the broker.</summary>
    public PasswordQualityRules Describe() => new(
        MinimumLength,
        MaxCharacterRun,
        (int)MinimumStrength,
        RejectAccountNames,
        RejectSeasonsWithYears,
        BannedWords.Count > 0,
        BreachCheck != BreachCheckMode.Off,
        AdminResets switch
        {
            AdminResetRules.Off => PasswordRuleMode.Off,
            AdminResetRules.Enforce => PasswordRuleMode.Enforce,
            _ => PasswordRuleMode.Warn,
        });

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (MaxCharacterRun == 1)
        {
            yield return new ValidationResult("Use 2 or more (every password has runs of 1), or 0 to turn it off.", [nameof(MaxCharacterRun)]);
        }

        if (BannedWords.FirstOrDefault(word => PasswordWords.Normalize(word) is null) is { } shortWord)
        {
            yield return new ValidationResult($"\"{shortWord.Trim()}\" is too short. Banned words need 3 or more letters, or they'd refuse ordinary passwords.", [nameof(BannedWords)]);
        }
        else if (BannedWords.FirstOrDefault(word => word.Trim().Length > MaxBannedWordLength) is { } longWord)
        {
            yield return new ValidationResult($"\"{longWord.Trim()[..20]}...\" is too long. Use at most {MaxBannedWordLength} characters per word.", [nameof(BannedWords)]);
        }

        if (BreachCheck == BreachCheckMode.Offline && string.IsNullOrWhiteSpace(OfflineFile))
        {
            yield return new ValidationResult("Enter the path of the hash file, or choose another way to check.", [nameof(OfflineFile)]);
        }
        else if (!string.IsNullOrWhiteSpace(OfflineFile) && !IsFullPath(OfflineFile))
        {
            yield return new ValidationResult("Enter the full path, for example C:\\HIBP\\pwnedpasswords.txt.", [nameof(OfflineFile)]);
        }
    }

    private static bool IsFullPath(string path)
    {
        var trimmed = path.Trim();
        return trimmed.IndexOfAny(Path.GetInvalidPathChars()) < 0 && Path.IsPathFullyQualified(trimmed);
    }
}
