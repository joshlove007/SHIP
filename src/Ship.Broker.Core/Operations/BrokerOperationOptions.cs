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
}
