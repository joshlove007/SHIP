using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// SHIP's own format for stored answers: <c>ship1#</c> followed by JSON with the questions in clear and, per answer, a
/// random 16-byte salt, an iteration count and <c>HMAC-SHA256(pepper, label || PBKDF2-HMAC-SHA512(answer, salt, n, 64))</c>
/// over the answer normalized by <see cref="AnswerText.Normalize"/>. The pepper (<see cref="IAnswerPepper"/>) never
/// leaves the broker, so even someone who can read the attribute (by default every authenticated user can read
/// <c>pwmResponseSet</c>) can't test guesses offline. PWM can't read this format.
/// </summary>
public static class ShipResponseSet
{
    public const string Prefix = "ship1#";
    public const int SaltBytes = 16;
    public const int DefaultIterations = 210_000;
    internal const int MaxIterations = 10_000_000;

    private static readonly byte[] Label = "SHIP security answer v1\n"u8.ToArray();

    private static readonly JsonSerializerOptions JsonOptions = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    /// <summary>Hashes the answers into a value to store. Answers must already be checked against the policy.</summary>
    public static string Create(IReadOnlyList<(string Question, bool AdminDefined, string Answer)> answers, bool caseInsensitive, DateTimeOffset now, IAnswerPepper pepper, int iterations)
    {
        ArgumentNullException.ThrowIfNull(answers);
        ArgumentNullException.ThrowIfNull(pepper);
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1);
        var responses = answers.Select(answer =>
        {
            var salt = RandomNumberGenerator.GetBytes(SaltBytes);
            var mac = Hash(AnswerText.Normalize(answer.Answer, caseInsensitive), salt, iterations, pepper);
            return new WireResponse(answer.Question, answer.AdminDefined, Convert.ToBase64String(salt), iterations, Convert.ToBase64String(mac));
        }).ToList();
        return Prefix + JsonSerializer.Serialize(new WireSet(1, now.ToUniversalTime(), caseInsensitive, responses), JsonOptions);
    }

    public static StoredResponseSet? Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!value.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        WireSet? set;
        try
        {
            set = JsonSerializer.Deserialize<WireSet>(value.AsSpan(Prefix.Length), JsonOptions);
        }
        catch (JsonException)
        {
            return null;
        }

        if (set is not { Version: 1, Responses: { Count: > 0 } wire })
        {
            return null;
        }

        var responses = new List<StoredResponse>();
        foreach (var response in wire)
        {
            if (string.IsNullOrWhiteSpace(response.Question))
            {
                return null;
            }

            responses.Add(new StoredResponse(response.Question, response.AdminDefined, new ShipAnswer(response.Salt, response.Iterations, response.Hash, set.CaseInsensitive)));
        }

        return new StoredResponseSet(ResponseFormat.Ship, responses, set.SetAt);
    }

    internal static byte[] Hash(string normalized, byte[] salt, int iterations, IAnswerPepper pepper)
    {
        var password = Encoding.UTF8.GetBytes(normalized);
        var derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA512, 64);
        var input = new byte[Label.Length + derived.Length];
        try
        {
            Label.CopyTo(input, 0);
            derived.CopyTo(input, Label.Length);
            return HMACSHA256.HashData(pepper.Value.Span, input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private sealed record WireSet(
        [property: JsonPropertyName("v")] int Version,
        [property: JsonPropertyName("at")] DateTimeOffset? SetAt,
        [property: JsonPropertyName("ci")] bool CaseInsensitive,
        [property: JsonPropertyName("r")] IReadOnlyList<WireResponse>? Responses);

    private sealed record WireResponse(
        [property: JsonPropertyName("q")] string Question,
        [property: JsonPropertyName("ad")] bool AdminDefined,
        [property: JsonPropertyName("s")] string? Salt,
        [property: JsonPropertyName("n")] int Iterations,
        [property: JsonPropertyName("h")] string? Hash);
}
