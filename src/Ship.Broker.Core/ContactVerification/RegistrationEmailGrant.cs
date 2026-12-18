namespace Ship.Broker.Core.ContactVerification;

/// <summary>A proof <see cref="RegistrationEmailProofs.Claim"/> accepted and reserved.</summary>
public sealed record RegistrationEmailGrant(string ProofId, DateTimeOffset ExpiresAt);
