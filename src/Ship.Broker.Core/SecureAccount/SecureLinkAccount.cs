namespace Ship.Broker.Core.SecureAccount;

/// <summary>The account a "Wasn't me" link was issued for.</summary>
/// <param name="Repeated">The link was used moments ago (<see cref="SecureLinkUses.RepeatGrace"/>) and this repeats it.</param>
public sealed record SecureLinkAccount(string Sid, string SamAccountName, bool Repeated = false);
