namespace Ship.Broker.Core.SecureAccount;

/// <summary>The account a "Wasn't me" link was issued for.</summary>
public sealed record SecureLinkAccount(string Sid, string SamAccountName);
