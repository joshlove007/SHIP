using System.Buffers.Binary;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// One access control entry of a DACL, as read from (or written to) a self-relative security descriptor. Object entries
/// (types 5 and 6) carry the property, property set, extended right or class they're limited to, and the class of
/// descendants that inherit them.
/// </summary>
public sealed record AccessEntry(byte Type, byte Flags, int Mask, Guid? ObjectType, Guid? InheritedObjectType, string Sid, byte[] SidBytes)
{
    public const byte AccessAllowed = 0x00;
    public const byte AccessDenied = 0x01;
    public const byte AccessAllowedObject = 0x05;
    public const byte AccessDeniedObject = 0x06;

    public const byte ObjectInherit = 0x01;
    public const byte ContainerInherit = 0x02;
    public const byte NoPropagateInherit = 0x04;
    public const byte InheritOnly = 0x08;
    public const byte Inherited = 0x10;

    private const int ObjectTypePresent = 0x1;

    /// <summary>The bytes as read, kept so an entry SHIP doesn't change is written back exactly as it was.</summary>
    public byte[]? Raw { get; init; }
    private const int InheritedObjectTypePresent = 0x2;

    /// <summary>Allow entries, including callback and object ones: everything but the deny types.</summary>
    public bool IsAllow => !IsDeny;

    public bool IsDeny => Type is AccessDenied or AccessDeniedObject or 0x0A or 0x0C;

    /// <summary>An entry SHIP understands fully: plain or object allow and deny (not callback or conditional entries).</summary>
    public bool IsKnownType => Type is AccessAllowed or AccessDenied or AccessAllowedObject or AccessDeniedObject;

    public bool IsInherited => (Flags & Inherited) != 0;

    public bool IsInheritOnly => (Flags & InheritOnly) != 0;

    public bool AppliesToChildren => (Flags & ContainerInherit) != 0;

    /// <summary>The same entry: type, flags, rights, object types and trustee (padding in the stored bytes aside).</summary>
    public bool SameAs(AccessEntry other) =>
        other is not null && Type == other.Type && Flags == other.Flags && Mask == other.Mask && ObjectType == other.ObjectType &&
        InheritedObjectType == other.InheritedObjectType && string.Equals(Sid, other.Sid, StringComparison.OrdinalIgnoreCase);

    /// <summary>A new allow entry; an object entry when it's limited to an object type or inherited by one class only.</summary>
    public static AccessEntry Allow(string sid, int mask, byte flags, Guid? objectType = null, Guid? inheritedObjectType = null)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var isObject = objectType is not null || inheritedObjectType is not null;
        var bytes = SecurityIdentifiers.ToBytes(sid) ?? throw new ArgumentException("Not a SID.", nameof(sid));
        return new AccessEntry(isObject ? AccessAllowedObject : AccessAllowed, flags, mask, objectType, inheritedObjectType, SecurityIdentifiers.Text(bytes)!, bytes);
    }

    /// <summary>The entry in its binary form.</summary>
    public byte[] ToBytes()
    {
        if (Raw is not null)
        {
            return Raw;
        }

        var isObject = IsObjectType(Type);
        var length = 8 + (isObject ? 4 + (ObjectType is null ? 0 : 16) + (InheritedObjectType is null ? 0 : 16) : 0) + SidBytes.Length;
        var raw = new byte[length];
        raw[0] = Type;
        raw[1] = Flags;
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(2), (ushort)length);
        BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(4), Mask);
        var offset = 8;
        if (isObject)
        {
            BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(8), (ObjectType is null ? 0 : ObjectTypePresent) | (InheritedObjectType is null ? 0 : InheritedObjectTypePresent));
            offset = 12;
            if (ObjectType is { } objectType)
            {
                objectType.TryWriteBytes(raw.AsSpan(offset));
                offset += 16;
            }

            if (InheritedObjectType is { } inherited)
            {
                inherited.TryWriteBytes(raw.AsSpan(offset));
                offset += 16;
            }
        }

        SidBytes.CopyTo(raw, offset);
        return raw;
    }

    /// <summary>Reads one entry; throws <see cref="FormatException"/> when it's malformed.</summary>
    internal static AccessEntry Parse(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 8)
        {
            throw new FormatException("An entry is too short.");
        }

        var type = raw[0];
        var mask = BinaryPrimitives.ReadInt32LittleEndian(raw[4..]);
        var body = 8;
        Guid? objectType = null;
        Guid? inheritedObjectType = null;
        if (IsObjectType(type))
        {
            if (raw.Length < 12)
            {
                throw new FormatException("An object entry is too short.");
            }

            var flags = BinaryPrimitives.ReadInt32LittleEndian(raw[8..]);
            body = 12;
            if ((flags & ObjectTypePresent) != 0)
            {
                objectType = raw.Length >= body + 16 ? new Guid(raw.Slice(body, 16)) : throw new FormatException("An object entry is too short.");
                body += 16;
            }

            if ((flags & InheritedObjectTypePresent) != 0)
            {
                inheritedObjectType = raw.Length >= body + 16 ? new Guid(raw.Slice(body, 16)) : throw new FormatException("An object entry is too short.");
                body += 16;
            }
        }

        if (raw.Length < body + 8 || raw.Length < body + 8 + (4 * raw[body + 1]))
        {
            throw new FormatException("An entry's SID runs past its end.");
        }

        var sidBytes = raw.Slice(body, 8 + (4 * raw[body + 1])).ToArray();
        var sid = SecurityIdentifiers.Text(sidBytes) ?? throw new FormatException("An entry's SID isn't valid.");
        return new AccessEntry(type, raw[1], mask, objectType, inheritedObjectType, sid, sidBytes) { Raw = raw.ToArray() };
    }

    private static bool IsObjectType(byte type) => type is AccessAllowedObject or AccessDeniedObject or 0x07 or 0x08 or 0x0B or 0x0C or 0x0F or 0x10;

    public override string ToString() =>
        $"{(IsDeny ? "Deny" : "Allow")} {Sid} 0x{Mask:X} flags 0x{Flags:X2}{(ObjectType is { } o ? $" object {o:D}" : null)}{(InheritedObjectType is { } i ? $" inherited by {i:D}" : null)}";
}
