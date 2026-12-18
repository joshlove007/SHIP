namespace Ship.Broker.Core.Questions;

/// <summary>A user's stored security answers, as read from the store, in PWM's format or SHIP's own.</summary>
/// <param name="SetAt">When the answers were saved, if the value says.</param>
public sealed record StoredResponseSet(ResponseFormat Format, IReadOnlyList<StoredResponse> Responses, DateTimeOffset? SetAt)
{
    /// <summary>The responses SHIP can check (PWM's bcrypt and scrypt answers can't be, so they don't count).</summary>
    public IReadOnlyList<StoredResponse> Usable => [.. Responses.Where(response => response.Answer.IsSupported)];

    /// <summary>Reads a stored value in either format. Null when there is none or SHIP can't read it.</summary>
    public static StoredResponseSet? Parse(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null
        : value.StartsWith(ShipResponseSet.Prefix, StringComparison.Ordinal) ? ShipResponseSet.Parse(value)
        : PwmResponseSet.Parse(value);
}
