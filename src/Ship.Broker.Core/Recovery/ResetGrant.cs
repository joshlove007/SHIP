namespace Ship.Broker.Core.Recovery;

/// <summary>
/// A reset token the broker accepted: which account it is for, the id that makes it single use, and what the account proved
/// to get it (so the reset can check those proofs still meet the account's recovery profile).
/// </summary>
/// <param name="CorrectAnswers">How many security answers were checked right to get it (0: none).</param>
/// <param name="AuthenticatorProven">A code from the account's authenticator app (or one of its recovery codes) was checked right.</param>
/// <param name="PushProven">A code sent to the account's push channel was checked right.</param>
/// <param name="UsedPwmAnswers">The security answers checked were in PWM's format (the token carries it, since it outlives a restart).</param>
public sealed record ResetGrant(
    string Sid, string TokenId, DateTimeOffset ExpiresAt, bool EmailProven = false, int CorrectAnswers = 0, bool AuthenticatorProven = false, bool PushProven = false,
    bool UsedPwmAnswers = false)
{
    public bool QuestionsProven => CorrectAnswers > 0;
}
