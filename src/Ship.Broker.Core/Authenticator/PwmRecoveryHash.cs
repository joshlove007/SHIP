namespace Ship.Broker.Core.Authenticator;

/// <summary>How PWM hashed recovery codes (its <c>recoveryInfo</c>): <see cref="Count"/> rounds of <see cref="Method"/> over salt and code.</summary>
/// <param name="Salt">Null when PWM stored the codes without a salt.</param>
/// <param name="Method">A Java digest name (<c>SHA1</c>, <c>SHA-256</c>, ...); null means PWM's default, SHA1.</param>
/// <param name="Count">0 when the codes are stored as they are (PWM's PAM text format).</param>
public sealed record PwmRecoveryHash(string? Salt, string? Method, int Count);
