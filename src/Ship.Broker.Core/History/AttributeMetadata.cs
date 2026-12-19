namespace Ship.Broker.Core.History;

/// <summary>When Active Directory last wrote one attribute of an object (one msDS-ReplAttributeMetaData value).</summary>
/// <param name="Server">The originating domain controller's NTDS Settings DN, when Active Directory still knows it.</param>
public sealed record AttributeMetadata(string Attribute, long Version, DateTimeOffset? Changed, Guid? InvocationId, string? Server);
