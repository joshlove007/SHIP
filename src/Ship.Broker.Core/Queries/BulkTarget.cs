using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// A bulk action ready to check objects against: the request, how the audit log describes it, and what it acts with, read
/// as the admin (the group, the container, the attribute).
/// </summary>
internal sealed record BulkTarget(BulkRequest Request, string Description, AdminObjectState? Group = null, AdminObjectState? Container = null, string? Attribute = null, string? AppOuDn = null);
