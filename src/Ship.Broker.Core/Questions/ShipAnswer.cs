using System.Security.Cryptography;

namespace Ship.Broker.Core.Questions;

/// <summary>One answer in <see cref="ShipResponseSet"/>'s format.</summary>
public sealed class ShipAnswer : StoredAnswer
{
    private readonly byte[]? _salt;
    private readonly byte[]? _hash;
    private readonly int _iterations;
    private readonly bool _caseInsensitive;

    internal ShipAnswer(string? salt, int iterations, string? hash, bool caseInsensitive)
    {
        _salt = Decode(salt);
        _hash = Decode(hash);
        _iterations = iterations;
        _caseInsensitive = caseInsensitive;
    }

    public override string Format => "ship1";

    public override long Cost => _iterations;

    public override bool IsSupported =>
        _salt is { Length: >= 8 } && _hash is { Length: 32 } && _iterations is > 0 and <= ShipResponseSet.MaxIterations;

    public override bool Matches(string answer, IAnswerPepper pepper)
    {
        ArgumentNullException.ThrowIfNull(answer);
        ArgumentNullException.ThrowIfNull(pepper);
        return IsSupported &&
            CryptographicOperations.FixedTimeEquals(ShipResponseSet.Hash(AnswerText.Normalize(answer, _caseInsensitive), _salt!, _iterations, pepper), _hash);
    }

    private static byte[]? Decode(string? base64)
    {
        try
        {
            return string.IsNullOrEmpty(base64) ? null : Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
