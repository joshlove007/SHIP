namespace Ship.Broker.Core.Questions;

/// <summary>
/// Keeps a user's stored security answers (one opaque value per user, in PWM's or SHIP's format). The broker picks the
/// store from <see cref="SecurityQuestionsPolicy.Storage"/>. Values are never logged.
/// </summary>
public interface IResponseStore
{
    ResponseStorage Storage { get; }

    /// <summary>The stored value, or null when the user has none. Reads with the broker's own rights.</summary>
    Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the stored value, or removes it when <paramref name="value"/> is null. <paramref name="actingAs"/> is whose
    /// rights the change uses where the store has rights of its own (the directory): the user for their own answers, an
    /// admin when clearing someone else's.
    /// </summary>
    Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken);
}
