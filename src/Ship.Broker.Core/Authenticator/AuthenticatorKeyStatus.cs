namespace Ship.Broker.Core.Authenticator;

/// <summary>Where the key lives, for Settings: kept across restarts or not, and when it was created (null if not yet).</summary>
/// <param name="Location">Where it's kept, as Settings says it (see <see cref="Questions.AnswerPepperStatus"/>).</param>
public sealed record AuthenticatorKeyStatus(bool Persistent, DateTimeOffset? CreatedAt, string Location = Questions.AnswerPepperStatus.OnThisDomainController);
