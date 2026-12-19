namespace Ship.Channel;

/// <summary>
/// The bot check on anonymous forms (self-registration, forgotten passwords, and sign-in after failures): the portal issues
/// and checks proof-of-work challenges itself; the broker only holds the settings, so they live with the other limits in
/// Settings.
/// </summary>
public static class ProofOfWorkOperations
{
    /// <summary>No payload → <see cref="ProofOfWorkSettings"/>. Anonymous.</summary>
    public const string GetSettings = "proofofwork.settings";
}

/// <summary>The <c>ProofOfWork</c> policy as the portal applies it (the defaults when the section can't be used).</summary>
/// <param name="Enabled">Whether registration and forgotten passwords ask for the check, and sign-in after failures.</param>
/// <param name="BaseDifficulty">Leading zero bits a solution needs normally.</param>
/// <param name="MaxDifficulty">The most leading zero bits the check ever asks for, however busy it gets.</param>
/// <param name="SignInAfterFailures">Recent failed sign-ins from one address or for one username before sign-in asks too; 0 asks every time.</param>
public sealed record ProofOfWorkSettings(bool Enabled, int BaseDifficulty, int MaxDifficulty, int SignInAfterFailures);
