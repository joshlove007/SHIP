using System.Buffers.Binary;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// "User cannot change password" the way ADUC does it: Active Directory ignores the PASSWD_CANT_CHANGE bit of
/// userAccountControl, so ADUC denies the Change Password extended right to Everyone and to SELF in the account's
/// permissions, and allows it again to clear the option. This works on the security descriptor as Active Directory returns
/// it (self-relative, usually with only the DACL asked for) and touches only the account's own (not inherited) entries for
/// that one right. It reads the binary format itself, so the decision can be tested on any platform.
/// </summary>
public static class ChangePasswordRights
{
    /// <summary>The User-Change-Password extended right (its rightsGuid in the schema's extended rights).</summary>
    public static readonly Guid ChangePassword = new("ab721a53-1e2f-11d0-9819-00aa0040529b");

    /// <summary>ADS_RIGHT_DS_CONTROL_ACCESS: the right to perform an extended right.</summary>
    internal const int ControlAccess = 0x100;

    internal const byte AccessAllowed = 0x00;
    internal const byte AccessDenied = 0x01;
    internal const byte AccessAllowedObject = 0x05;
    internal const byte AccessDeniedObject = 0x06;
    internal const byte InheritedAce = 0x10;
    internal const int ObjectTypePresent = 0x1;
    internal const byte InheritOnly = 0x08;

    // OBJECT_INHERIT_ACE and CONTAINER_INHERIT_ACE.
    private const byte Inheritable = 0x01 | 0x02;

    /// <summary>GENERIC_ALL, which covers every extended right; stored descriptors usually hold it mapped to the specific rights.</summary>
    internal const int GenericAll = 0x10000000;

    private const ushort SelfRelative = 0x8000;
    private const ushort DaclPresent = 0x0004;
    private const byte AclRevisionDs = 4;
    private const int HeaderLength = 20;

    /// <summary>S-1-1-0 and S-1-5-10 in their binary form.</summary>
    internal static readonly byte[] Everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    internal static readonly byte[] Self = [1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0];

    /// <summary>S-1-5-11, which every signed-in user has too.</summary>
    internal static readonly byte[] AuthenticatedUsers = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];

    /// <summary>One access control entry as read: its type, flags, access mask, object type (for object entries) and trustee.</summary>
    internal sealed record Entry(byte Type, byte Flags, int Mask, Guid? ObjectType, bool HasInheritedObjectType, byte[] Sid, byte[] Raw)
    {
        public bool IsInherited => (Flags & InheritedAce) != 0;

        public bool IsDeny => Type is AccessDenied or AccessDeniedObject or 0x0A or 0x0C;

        /// <summary>Everyone's or SELF's entry for the Change Password right (alone or with other rights).</summary>
        public bool IsChangePassword =>
            Type is AccessAllowedObject or AccessDeniedObject && (Mask & ControlAccess) != 0 && ObjectType == ChangePassword &&
            (Sid.AsSpan().SequenceEqual(Everyone) || Sid.AsSpan().SequenceEqual(Self));

        /// <summary>
        /// A deny entry that stops the user changing their own password, whoever wrote it: see <see cref="AboutChangePassword"/>.
        /// </summary>
        public bool BlocksChangePassword(IReadOnlyList<byte[]>? token) => IsDeny && AboutChangePassword(token);

        /// <summary>An allow entry that lets the user change their own password: see <see cref="AboutChangePassword"/>.</summary>
        public bool GrantsChangePassword(IReadOnlyList<byte[]>? token) => Type is AccessAllowed or AccessAllowedObject && AboutChangePassword(token);

        /// <summary>
        /// For Everyone, SELF, Authenticated Users (which every user signing in has) or a SID in the user's token (their own
        /// and every group they're in, nested ones included), in effect on the account itself (not only passed on to
        /// children), and covering the Change Password right: that right alone, all extended rights (no object type), or
        /// full control.
        /// </summary>
        private bool AboutChangePassword(IReadOnlyList<byte[]>? token) =>
            (Flags & InheritOnly) == 0 && (Mask & (ControlAccess | GenericAll)) != 0 &&
            (ObjectType is null || ObjectType == ChangePassword) &&
            (Sid.AsSpan().SequenceEqual(Everyone) || Sid.AsSpan().SequenceEqual(Self) || Sid.AsSpan().SequenceEqual(AuthenticatedUsers) ||
             (token is not null && token.Any(sid => Sid.AsSpan().SequenceEqual(sid))));
    }

    /// <summary>
    /// Whether the account's permissions keep the user from changing their password: an entry denies it (see
    /// <see cref="Entry.BlocksChangePassword"/>), its own or inherited, ADUC's or broader ones, or no entry allows it (Windows
    /// refuses what nothing allows). <paramref name="token"/> holds the SIDs in the user's token (their own and their
    /// groups', in binary form), when known.
    /// </summary>
    public static bool IsDenied(byte[] descriptor, IReadOnlyList<byte[]>? token = null)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        var dacl = Read(descriptor).Dacl;
        return dacl.Any(entry => entry.BlocksChangePassword(token)) || !dacl.Any(entry => entry.GrantsChangePassword(token));
    }

    /// <summary>
    /// What <see cref="Apply"/> makes, but only when the result says what was asked by the same rule <see cref="IsDenied"/>
    /// reads it with; null otherwise. Clearing the option removes only ADUC's own entries, never an inherited deny entry,
    /// one for more rights than this one (all extended rights, full control) or one for another group, so when one of those
    /// stays the account still can't change its password, and nothing should be written.
    /// </summary>
    public static byte[]? Change(byte[] descriptor, bool deny, IReadOnlyList<byte[]>? token = null)
    {
        var updated = Apply(descriptor, deny);
        return IsDenied(updated, token) == deny ? updated : null;
    }

    /// <summary>
    /// The Account tab's edit for <see cref="DaclWrite.Apply"/>: <see cref="Change"/> on the fresh copy. A copy SHIP can't
    /// read, or a change that would make it too large, is <see cref="AdminChangeOutcome.Failed"/> (which a retry after a made
    /// write turns into <see cref="AdminChangeOutcome.Unverified"/>); one that would leave a deny entry SHIP doesn't remove is
    /// <see cref="AdminChangeOutcome.Unsupported"/>. <paramref name="refused"/> hears why, as a result and a reason.
    /// </summary>
    public static Func<byte[], DaclEdit> Edit(bool deny, IReadOnlyList<byte[]>? token, Action<string, string> refused)
    {
        ArgumentNullException.ThrowIfNull(refused);
        return descriptor =>
        {
            byte[]? updated;
            try
            {
                updated = Change(descriptor, deny, token);
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException)
            {
                refused("permissions SHIP can't read", ex.Message);
                return DaclEdit.Stop(AdminChangeOutcome.Failed);
            }

            if (updated is null)
            {
                refused("not changed", "a deny entry SHIP doesn't remove (inherited, for more rights than changing the password, or for another group) would stay");
                return DaclEdit.Stop(AdminChangeOutcome.Unsupported);
            }

            return DaclEdit.To(updated);
        };
    }

    /// <summary>
    /// The descriptor with the account's own Change Password entries for Everyone and SELF replaced by deny entries (placed
    /// first, as Windows orders them) or, with <paramref name="deny"/> false, by allow entries placed after the account's own
    /// deny entries. Entries that grant or deny more than this one right, and inherited ones, are left alone.
    /// </summary>
    public static byte[] Apply(byte[] descriptor, bool deny)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        var (control, owner, group, sacl, dacl) = Read(descriptor);
        // Only entries for this account alone: one passed on to what's below (or only to what's below) isn't SHIP's to change.
        var entries = dacl.Where(entry => !(entry.IsChangePassword && !entry.IsInherited && entry.Mask == ControlAccess && !entry.HasInheritedObjectType &&
                                            (entry.Flags & (InheritOnly | Inheritable)) == 0)).ToList();
        var at = deny ? 0 : entries.TakeWhile(entry => entry.IsDeny && !entry.IsInherited).Count();
        var type = deny ? AccessDeniedObject : AccessAllowedObject;
        entries.InsertRange(at, [NewEntry(type, Self), NewEntry(type, Everyone)]);
        return Write(control, owner, group, sacl, entries);
    }

    /// <summary>A self-relative security descriptor of these parts, with <paramref name="entries"/> as its DACL.</summary>
    internal static byte[] Write(ushort control, byte[]? owner, byte[]? group, byte[]? sacl, IReadOnlyList<Entry> entries)
    {
        var aclLength = 8 + entries.Sum(entry => entry.Raw.Length);
        if (aclLength > ushort.MaxValue)
        {
            throw new InvalidOperationException("The account's permissions would be too large.");
        }

        var acl = new byte[aclLength];
        acl[0] = AclRevisionDs;
        BinaryPrimitives.WriteUInt16LittleEndian(acl.AsSpan(2), (ushort)aclLength);
        BinaryPrimitives.WriteUInt16LittleEndian(acl.AsSpan(4), (ushort)entries.Count);
        var offset = 8;
        foreach (var entry in entries)
        {
            entry.Raw.CopyTo(acl, offset);
            offset += entry.Raw.Length;
        }

        // Self-relative: the header, then each part that's there, with offsets to them.
        var parts = new[] { sacl, acl, owner, group };
        var result = new byte[HeaderLength + parts.Sum(part => part?.Length ?? 0)];
        result[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2), (ushort)(control | SelfRelative | DaclPresent));
        var next = HeaderLength;
        foreach (var (part, field) in new[] { (sacl, 12), (acl, 16), (owner, 4), (group, 8) })
        {
            if (part is null)
            {
                continue;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(field), (uint)next);
            part.CopyTo(result, next);
            next += part.Length;
        }

        return result;
    }

    /// <summary>Whether a self-relative security descriptor has a DACL at all (the DACL flag, and an offset to one).</summary>
    internal static bool HasDacl(byte[] descriptor) =>
        descriptor.Length < HeaderLength ||
        ((BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(2)) & DaclPresent) != 0 && BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16)) != 0);

    /// <summary>The parts of a self-relative security descriptor; the DACL as its entries.</summary>
    internal static (ushort Control, byte[]? Owner, byte[]? Group, byte[]? Sacl, List<Entry> Dacl) Read(byte[] descriptor)
    {
        var span = descriptor.AsSpan();
        if (span.Length < HeaderLength || span[0] != 1)
        {
            throw new FormatException("Not a security descriptor.");
        }

        var control = BinaryPrimitives.ReadUInt16LittleEndian(span[2..]);
        if ((control & SelfRelative) == 0 || (control & DaclPresent) == 0)
        {
            throw new FormatException("The security descriptor isn't self-relative or has no DACL.");
        }

        var owner = Sid(descriptor, Offset(span, 4));
        var group = Sid(descriptor, Offset(span, 8));
        var sacl = Acl(descriptor, Offset(span, 12));
        var dacl = Acl(descriptor, Offset(span, 16)) ?? throw new FormatException("The security descriptor has no DACL.");
        return (control, owner, group, sacl, Entries(dacl));
    }

    /// <summary>An offset into the descriptor: 0 (not there), or past the header and room for at least 8 bytes.</summary>
    private static int Offset(ReadOnlySpan<byte> span, int field)
    {
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(span[field..]);
        return offset == 0 ? 0
            : offset >= HeaderLength && offset <= (uint)span.Length - 8 ? (int)offset
            : throw new FormatException("An offset points outside the security descriptor.");
    }

    private static byte[]? Sid(byte[] descriptor, int offset)
    {
        if (offset == 0)
        {
            return null;
        }

        var length = 8 + (4 * descriptor[offset + 1]);
        return offset + length <= descriptor.Length ? descriptor[offset..(offset + length)] : throw new FormatException("A SID runs past the end of the security descriptor.");
    }

    private static byte[]? Acl(byte[] descriptor, int offset)
    {
        if (offset == 0)
        {
            return null;
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(offset + 2));
        return length >= 8 && offset + length <= descriptor.Length ? descriptor[offset..(offset + length)] : throw new FormatException("An ACL runs past the end of the security descriptor.");
    }

    private static List<Entry> Entries(byte[] acl)
    {
        var count = BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(4));
        var entries = new List<Entry>(count);
        var offset = 8;
        for (var i = 0; i < count; i++)
        {
            if (offset + 4 > acl.Length)
            {
                throw new FormatException("An entry runs past the end of the ACL.");
            }

            var size = BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(offset + 2));
            if (size < 8 || offset + size > acl.Length)
            {
                throw new FormatException("An entry runs past the end of the ACL.");
            }

            var raw = acl[offset..(offset + size)];
            entries.Add(Parse(raw));
            offset += size;
        }

        return entries;
    }

    private static Entry Parse(byte[] raw)
    {
        var type = raw[0];
        var mask = BinaryPrimitives.ReadInt32LittleEndian(raw.AsSpan(4));
        var body = 8;
        Guid? objectType = null;
        var inheritedObjectType = false;
        if (type is AccessAllowedObject or AccessDeniedObject or 0x07 or 0x08 or 0x0B or 0x0C or 0x0F or 0x10)
        {
            if (raw.Length < 12)
            {
                throw new FormatException("An object entry is too short.");
            }

            var flags = BinaryPrimitives.ReadInt32LittleEndian(raw.AsSpan(8));
            body = 12;
            if ((flags & ObjectTypePresent) != 0)
            {
                objectType = raw.Length >= body + 16 ? new Guid(raw.AsSpan(body, 16)) : throw new FormatException("An object entry is too short.");
                body += 16;
            }

            if ((flags & 0x2) != 0)
            {
                inheritedObjectType = true;
                body += 16;
            }
        }

        var sid = body + 8 <= raw.Length && body + 8 + (4 * raw[body + 1]) <= raw.Length ? raw[body..(body + 8 + (4 * raw[body + 1]))] : [];
        return new Entry(type, raw[1], mask, objectType, inheritedObjectType, sid, raw);
    }

    private static Entry NewEntry(byte type, byte[] sid)
    {
        var raw = new byte[8 + 4 + 16 + sid.Length];
        raw[0] = type;
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(2), (ushort)raw.Length);
        BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(4), ControlAccess);
        BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(8), ObjectTypePresent);
        ChangePassword.TryWriteBytes(raw.AsSpan(12));
        sid.CopyTo(raw, 28);
        return Parse(raw);
    }
}
