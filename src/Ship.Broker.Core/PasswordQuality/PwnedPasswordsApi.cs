using System.Net;
using System.Text;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// <c>https://api.pwnedpasswords.com/range/{prefix}</c> over HTTPS, with the <c>Add-Padding</c> header so every answer is
/// about the same size and an observer of the (encrypted) traffic can't tell the prefixes apart by length. The padding
/// entries have a count of 0. No API key is needed for this endpoint.
/// </summary>
public sealed class PwnedPasswordsApi : IPwnedPasswordsRange
{
    public static readonly Uri BaseAddress = new("https://api.pwnedpasswords.com/range/");

    /// <summary>Real answers are about 40 KB, padded ones a little more; anything far bigger isn't the API.</summary>
    public const int MaxResponseBytes = 1024 * 1024;

    // The caller's token carries the timeout from policy, so the client itself doesn't time out.
    private static readonly HttpClient SharedClient = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(15),
        AutomaticDecompression = DecompressionMethods.All,
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
    };

    private readonly HttpClient _client;

    public PwnedPasswordsApi()
        : this(SharedClient)
    {
    }

    /// <summary>For tests: answers come from <paramref name="client"/>.</summary>
    internal PwnedPasswordsApi(HttpClient client) => _client = client;

    public async Task<string> GetRangeAsync(string prefix, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(prefix);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(BaseAddress, prefix));
        request.Headers.Add("Add-Padding", "true");
        request.Headers.UserAgent.ParseAdd("SHIP-broker");
        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Have I Been Pwned answered {(int)response.StatusCode} {response.ReasonPhrase}", null, response.StatusCode);
        }

        await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await body.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes)
            {
                throw new InvalidDataException("Have I Been Pwned's answer was far larger than expected.");
            }

            buffer.Write(chunk, 0, read);
        }

        var range = Encoding.ASCII.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        // Every range lists hundreds of suffixes (padding included), so an empty answer is a broken one, not "not breached":
        // failing here applies WhenBreachCheckFails instead of passing the password unchecked.
        return string.IsNullOrWhiteSpace(range) ? throw new InvalidDataException("Have I Been Pwned's answer was empty.") : range;
    }
}
