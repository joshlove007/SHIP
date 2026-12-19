using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.ProofOfWork;

/// <summary>
/// The <c>ProofOfWork</c> section of the broker policy (<c>policy.json</c> on the DC): the bot check on the anonymous forms.
/// The portal issues and checks the challenges (a browser finds a number whose SHA-256 hash starts with enough zero bits,
/// about a second's work on a phone); these settings only say when and how hard.
/// </summary>
/// <example>
/// <code>
/// "ProofOfWork": {
///   "Enabled": true,
///   "BaseDifficulty": 18,
///   "MaxDifficulty": 22,
///   "SignInAfterFailures": 3
/// }
/// </code>
/// </example>
[SettingsSection("Bot check", Description = "A short check the browser does by itself, with no puzzles and nothing sent to anyone else, before self-registration, a forgotten password, and sign-in after failed attempts. It slows down scripts that hammer these forms.", Order = 45)]
public sealed class ProofOfWorkPolicy : IValidatableObject
{
    public const string SectionName = "ProofOfWork";

    public const int MinimumDifficulty = 10;
    public const int MaximumDifficulty = 26;

    /// <summary>Asks for the check on self-registration and forgotten passwords, and on sign-in after failures. Default: on.</summary>
    [Display(Name = "Check browsers on the public forms", Description = "Create an account and Forgot password always ask; sign-in asks after failed attempts (below). People see \"Checking your browser\" for about a second.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Leading zero bits a solution needs when things are quiet. Each extra bit doubles the work: 18 takes about a second on
    /// a phone. Default: 18.
    /// </summary>
    [Display(Name = "Normal difficulty", Description = "Each step doubles the work. 18 takes about a second on a phone, less on a computer.", Order = 20)]
    [Range(MinimumDifficulty, MaximumDifficulty)]
    public int BaseDifficulty { get; set; } = 18;

    /// <summary>
    /// The most the check asks for when one address sends many requests, the portal is busy, or sign-ins keep failing.
    /// Default: 22 (16 times the normal work).
    /// </summary>
    [Display(Name = "Highest difficulty", Description = "The most it asks for under load or after many failures. 22 is 16 times the normal work, around 15 seconds on a phone.", Order = 30)]
    [Range(MinimumDifficulty, MaximumDifficulty)]
    public int MaxDifficulty { get; set; } = 22;

    /// <summary>
    /// Failed sign-ins from one address or for one username in 15 minutes before sign-in asks for the check too; 0 asks on
    /// every sign-in. Default: 3.
    /// </summary>
    [Display(Name = "Sign-in asks after this many failures", Description = "Failed sign-ins in 15 minutes from one address or for one username. 0 asks on every sign-in.", Order = 40)]
    [Range(0, 100)]
    public int SignInAfterFailures { get; set; } = 3;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (MaxDifficulty < BaseDifficulty)
        {
            yield return new ValidationResult("The highest difficulty can't be lower than the normal one.", [nameof(MaxDifficulty)]);
        }
    }
}
