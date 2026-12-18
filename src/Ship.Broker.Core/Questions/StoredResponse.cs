namespace Ship.Broker.Core.Questions;

/// <summary>One stored question and its (hashed) answer.</summary>
public sealed record StoredResponse(string Question, bool AdminDefined, StoredAnswer Answer);
