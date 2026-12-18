namespace Ship.Broker.Core.Recovery;

/// <summary>
/// A reset token the broker accepted: which account it is for, the id that makes it single use, and what the account proved
/// to get it (so the reset can check those proofs still meet the account's recovery profile).
/// </summary>
/// <param name="CorrectAnswers">How many security answers were checked right to get it (0: none).</param>
public sealed record ResetGrant(string Sid, string TokenId, DateTimeOffset ExpiresAt, bool EmailProven = false, int CorrectAnswers = 0)
{
    public bool QuestionsProven => CorrectAnswers > 0;
}
