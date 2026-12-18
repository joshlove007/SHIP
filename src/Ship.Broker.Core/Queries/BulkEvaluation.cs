using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>What a bulk action would do to one object, as read just now, with what applying it needs.</summary>
/// <param name="Code">Why it's skipped, as an error code (<see cref="AdminErrorCodes"/>).</param>
/// <param name="Edit">For <see cref="AdminBulkAction.SetAttribute"/>: the checked change.</param>
/// <param name="Moved">For <see cref="AdminBulkAction.Move"/>: the object as the move read it.</param>
internal sealed record BulkEvaluation(
    Guid Id,
    string Name,
    AdminObjectKind Kind,
    string Location,
    AdminBulkItemState State,
    string Detail,
    string? Code = null,
    AdminEntry? Entry = null,
    AdminEditPlan? Edit = null,
    AdminObjectState? Moved = null)
{
    public AdminBulkItem ToItem() => new(Id, Name, Kind, Location, State, Detail);
}
