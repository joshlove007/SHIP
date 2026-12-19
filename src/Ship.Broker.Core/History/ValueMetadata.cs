namespace Ship.Broker.Core.History;

/// <summary>One value of a linked attribute (one msDS-ReplValueMetaData value).</summary>
/// <param name="Value">The linked object's DN, as Active Directory wrote it in the metadata.</param>
/// <param name="Created">When the value was first added.</param>
/// <param name="Deleted">When it was removed; null while it's there.</param>
public sealed record ValueMetadata(
    string Attribute, string Value, long Version, DateTimeOffset? Created, DateTimeOffset? Deleted, DateTimeOffset? Changed, Guid? InvocationId, string? Server);
