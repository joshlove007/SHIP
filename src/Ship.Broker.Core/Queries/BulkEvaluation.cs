using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>What a bulk action would do to one object, as read just now, with what applying it needs.</summary>
/// <param name="Code">Why it's skipped, as an error code (<see cref="AdminErrorCodes"/>).</param>
/// <param name="Edit">For <see cref="AdminBulkAction.SetAttribute"/>: the checked change.</param>
/// <param name="Moved">For <see cref="AdminBulkAction.Move"/>: the object as the move read it.</param>
/// <param name="MemberConfirmed">For <see cref="AdminBulkAction.RemoveFromGroup"/>: the object was seen in the group's members, so a strict removal that finds it gone means it changed meanwhile (otherwise it just wasn't a member).</param>
/// <param name="Before">For <see cref="AdminBulkAction.SetAttribute"/>: the attribute's values as read, so applying can tell they changed since the preview.</param>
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
    AdminObjectState? Moved = null,
    string? Before = null,
    bool MemberConfirmed = false)
{
    public AdminBulkItem ToItem() => new(Id, Name, Kind, Location, State, Detail);
}
