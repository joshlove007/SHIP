namespace Ship.Broker.Core.OneTimeCodes;

/// <summary>What <see cref="OneTimeCodeService.Verify"/> found.</summary>
public enum CodeCheckOutcome
{
    /// <summary>The code was right. It is used up now.</summary>
    Accepted,

    /// <summary>Wrong code, no active code, expired, or out of tries. Callers answer all of these the same way.</summary>
    Rejected,
}
