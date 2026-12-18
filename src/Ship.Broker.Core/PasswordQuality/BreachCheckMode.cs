using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>Where new passwords are looked up among breached ones (<see cref="PasswordRulesPolicy.BreachCheck"/>).</summary>
public enum BreachCheckMode
{
    /// <summary>No breach check.</summary>
    [Display(Name = "Don't check")]
    Off,

    /// <summary>The Have I Been Pwned range API, with k-anonymity: only the first 5 characters of the SHA-1 hash leave the broker.</summary>
    [Display(Name = "Online (Have I Been Pwned)")]
    Online,

    /// <summary>A hash file from the Have I Been Pwned downloader (<see cref="PasswordRulesPolicy.OfflineFile"/>).</summary>
    [Display(Name = "Offline (a downloaded hash file)")]
    Offline,
}
