using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>A bulk action and its target, checked for shape: the group, container or attribute it needs, and nothing else.</summary>
/// <param name="Value">For <see cref="AdminBulkAction.SetAttribute"/>: the new value, empty to clear it.</param>
internal sealed record BulkRequest(AdminBulkAction Action, Guid? Group = null, Guid? Container = null, string? Attribute = null, string? Value = null)
{
    public bool IsMembership => Action is AdminBulkAction.AddToGroup or AdminBulkAction.RemoveFromGroup;
}
