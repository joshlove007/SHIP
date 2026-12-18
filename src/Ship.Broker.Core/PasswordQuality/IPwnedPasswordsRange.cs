namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// The Have I Been Pwned range API: every breached password hash starting with a 5-character SHA-1 prefix. Only the prefix
/// leaves the broker. The broker's own implementation is <see cref="PwnedPasswordsApi"/>; tests supply a fake.
/// </summary>
public interface IPwnedPasswordsRange
{
    /// <summary>The response body: one <c>SUFFIX:COUNT</c> line per hash with that prefix (35 hex characters, then the count).</summary>
    /// <exception cref="HttpRequestException">The service couldn't be reached or answered with an error.</exception>
    Task<string> GetRangeAsync(string prefix, CancellationToken cancellationToken);
}
