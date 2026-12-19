namespace Ship.Portal.BotCheck;

/// <summary>The form a bot check challenge is for. A solution only counts on the form it was issued for.</summary>
public enum BotCheckPurpose : byte
{
    SignIn = 1,
    Registration = 2,
    Recovery = 3,
}

/// <summary>A challenge for the browser: find a counter so SHA-256(nonce || counter) starts with <see cref="Difficulty"/> zero bits.</summary>
/// <param name="Token">What the form sends back with the counter: the challenge, signed by the portal.</param>
/// <param name="NonceHex">The 16 random bytes to hash, in hex, for the browser.</param>
/// <param name="ValidFor">How long it has left from when it was made: what a browser goes by, since its own clock can be off.</param>
internal sealed record BotChallenge(string Token, string NonceHex, int Difficulty, DateTimeOffset ExpiresAt, TimeSpan ValidFor);

/// <summary>A browser's answer: the challenge it was given and the counter it found (decimal).</summary>
public sealed record BotCheckProof(string? Challenge, string? Counter);

/// <summary>What checking a proof found. Only <see cref="Passed"/> and <see cref="NotRequired"/> let the form go on.</summary>
internal enum BotCheckOutcome
{
    Passed,
    NotRequired,
    Missing,
    Malformed,
    BadSignature,
    WrongForm,
    WrongDifficulty,
    Expired,
    WrongSolution,
    Replayed,
    ReplayListFull,
    Unavailable,
}

/// <summary>The bot check can't hand out challenges right now (its signing key can't be read; event 1405).</summary>
internal sealed class BotCheckUnavailableException(Exception inner) : Exception("The bot check is unavailable.", inner);
