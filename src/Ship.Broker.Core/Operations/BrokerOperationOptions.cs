namespace Ship.Broker.Core.Operations;

/// <summary>Settings the host (or a test) passes to <see cref="BrokerCoreServiceCollectionExtensions.AddShipBrokerCore"/>.</summary>
public sealed class BrokerOperationOptions
{
    /// <summary>
    /// Every failed credential check takes at least this long, so an unknown username (no password check needed) can't
    /// be told apart from a wrong password by timing. Windows itself delays a failed logon by about 2 to 3 seconds
    /// (measured on a Server 2025 DC), so the floor has to sit above that.
    /// </summary>
    public TimeSpan MinimumFailureDuration { get; set; } = TimeSpan.FromSeconds(3.5);

    /// <summary>
    /// PBKDF2-SHA512 iterations for security answers SHIP saves (OWASP's 2023 figure). Stored with each answer, so changing
    /// it only affects answers saved afterwards. Tests lower it to stay fast.
    /// </summary>
    public int AnswerHashIterations { get; set; } = Questions.ShipResponseSet.DefaultIterations;

    /// <summary>
    /// The most work checking one stored security answer may take (<see cref="Questions.StoredAnswer.Cost"/>, in PBKDF2-SHA512
    /// iterations): 1,500,000 covers PWM's <c>PBKDF2_SHA512</c> at 500,000 iterations, about 0.75 s on a current server.
    /// Answers that cost more are treated like a format SHIP can't check. Every failed recovery answer check spends
    /// <c>QuestionsToAsk</c> times this, for any account, so the time taken can't tell an eligible account from an unknown
    /// one, and nobody can make the broker spend more. Tests lower it to stay fast.
    /// </summary>
    public int MaxAnswerCost { get; set; } = 1_500_000;
}
