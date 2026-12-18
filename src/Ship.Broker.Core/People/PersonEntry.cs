namespace Ship.Broker.Core.People;

/// <summary>
/// A person as the directory returned them, read as the signed-in user. <see cref="Attributes"/> holds whatever the
/// directory sent back; only the policy's allow-listed attributes ever leave the broker.
/// </summary>
public sealed record PersonEntry(Guid Id, string DistinguishedName, bool Enabled, IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes);
