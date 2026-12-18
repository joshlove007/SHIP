using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>A deleted object as the admin read it: the raw entry, what the console shows, and the link to where it was.</summary>
public sealed record DeletedObject(AdminEntry Entry, AdminDeletedObject Item, AdminObjectLink? ParentLink)
{
    /// <summary>How the audit log names it: its name, objectGUID and DN.</summary>
    public string Label => $"{Item.SamAccountName ?? Item.Name} ({Item.Id:D}, {Entry.DistinguishedName})";
}
