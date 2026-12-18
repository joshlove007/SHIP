namespace Ship.Broker.Core.Questions;

/// <summary>Where the answer pepper lives, for Settings: kept across restarts or not, and when it was created (null if not yet).</summary>
public sealed record AnswerPepperStatus(bool Persistent, DateTimeOffset? CreatedAt);