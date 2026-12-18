using System.Buffers.Binary;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// "Protect object from accidental deletion" the way ADUC sets it: an entry denying Everyone delete and delete subtree on
/// the object. Only entries in effect on the object itself count; one marked "this object's descendants only" (inherit-only)
/// protects what's below it, so it's neither read as this object's protection nor touched when that's cleared. Works on the
/// security descriptor as Active Directory returns it (self-relative, DACL only), so it can be tested on any platform.
/// </summary>
public static class DeletionProtection
{
    internal const int Delete = 0x10000;
    internal const int DeleteTree = 0x40;
    internal const int DeleteAndDeleteTree = Delete | DeleteTree;

    /// <summary>Whether the object is protected: an Everyone deny of both delete and delete subtree in effect on it, its own or inherited.</summary>
    /// <exception cref="FormatException">The descriptor can't be read.</exception>
    public static bool IsProtected(byte[] descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        return ChangePasswordRights.HasDacl(descriptor) &&
               ChangePasswordRights.Read(descriptor).Dacl.Any(entry => DeniesDelete(entry) && (entry.Mask & DeleteAndDeleteTree) == DeleteAndDeleteTree);
    }

    /// <summary>
    /// The descriptor with the object's own protection removed (delete and delete subtree taken out of its own Everyone
    /// deny entries, and entries left with nothing dropped), or null when it has none. <paramref name="stillProtected"/>
    /// says whether an inherited entry keeps protecting it anyway.
    /// </summary>
    /// <exception cref="FormatException">The descriptor can't be read.</exception>
    public static byte[]? Clear(byte[] descriptor, out bool stillProtected)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        stillProtected = false;
        if (!ChangePasswordRights.HasDacl(descriptor))
        {
            return null;
        }

        var (control, owner, group, sacl, dacl) = ChangePasswordRights.Read(descriptor);
        var changed = false;
        var entries = new List<ChangePasswordRights.Entry>(dacl.Count);
        foreach (var entry in dacl)
        {
            if (!DeniesDelete(entry) || entry.IsInherited)
            {
                entries.Add(entry);
                continue;
            }

            changed = true;
            var mask = entry.Mask & ~DeleteAndDeleteTree;
            if (mask != 0)
            {
                var raw = (byte[])entry.Raw.Clone();
                BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(4), mask);
                entries.Add(entry with { Mask = mask, Raw = raw });
            }
        }

        stillProtected = entries.Any(entry => DeniesDelete(entry) && (entry.Mask & DeleteAndDeleteTree) == DeleteAndDeleteTree);
        return changed ? ChangePasswordRights.Write(control, owner, group, sacl, entries) : null;
    }

    /// <summary>An Everyone deny of delete or delete subtree for the whole object (no object type), in effect on the object itself.</summary>
    private static bool DeniesDelete(ChangePasswordRights.Entry entry) =>
        entry.IsDeny && (entry.Flags & ChangePasswordRights.InheritOnly) == 0 && entry.ObjectType is null &&
        (entry.Mask & DeleteAndDeleteTree) != 0 && entry.Sid.AsSpan().SequenceEqual(ChangePasswordRights.Everyone);
}
