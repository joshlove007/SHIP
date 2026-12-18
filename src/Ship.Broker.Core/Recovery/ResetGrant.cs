namespace Ship.Broker.Core.Recovery;

/// <summary>
/// A reset token the broker accepted: which account it is for, the id that makes it single use, and what the account proved
/// to get it (so the reset can check those proofs still meet the account's recovery profile).
/// </summary>
public sealed record ResetGrant(string Sid, string TokenId, DateTimeOffset ExpiresAt, bool EmailProven = false, bool QuestionsProven = false);
