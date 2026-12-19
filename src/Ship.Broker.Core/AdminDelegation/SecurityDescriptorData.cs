using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// A self-relative security descriptor as Active Directory returns nTSecurityDescriptor (asked for with the SD flags
/// control, so usually only the owner and the DACL): its control flags, owner and DACL entries. It reads and writes the
/// binary format itself so the decisions can be tested on any platform, and refuses anything malformed.
/// </summary>
public sealed class SecurityDescriptorData
{
    public const ushort DaclPresent = 0x0004;
    public const ushort DaclAutoInheritRequired = 0x0100;
    public const ushort DaclAutoInherited = 0x0400;
    public const ushort DaclProtected = 0x1000;
    public const ushort SelfRelative = 0x8000;

    /// <summary>The control flags that belong to the DACL (inheritance blocked, auto-inherited), kept with it when it's written.</summary>
    public const ushort DaclFlags = DaclProtected | DaclAutoInherited | DaclAutoInheritRequired;

    private const int HeaderLength = 20;
    private const byte AclRevisionDs = 4;

    private SecurityDescriptorData(ushort control, string? owner, byte[] dacl, IReadOnlyList<AccessEntry> entries)
    {
        Control = control;
        Owner = owner;
        Dacl = dacl;
        Entries = entries;
    }

    public ushort Control { get; }

    /// <summary>The owner's SID, or null when the descriptor doesn't carry one (it wasn't asked for, or can't be read).</summary>
    public string? Owner { get; }

    /// <summary>The DACL exactly as stored: what a change compares to find out whether someone else changed it meanwhile.</summary>
    public byte[] Dacl { get; }

    public IReadOnlyList<AccessEntry> Entries { get; }

    /// <summary>"Include inheritable permissions from this object's parent" is off.</summary>
    public bool InheritanceBlocked => (Control & DaclProtected) != 0;

    /// <summary>Names this DACL (SHA-256 of its bytes, as hex), so a change made from an older copy can be refused.</summary>
    public string Version => Convert.ToHexString(SHA256.HashData(Dacl));

    /// <summary>
    /// Whether the entries are in the order Windows keeps (and evaluates) them: the object's own deny entries, then its own
    /// allow entries, then inherited ones (in the order they were inherited).
    /// </summary>
    public bool IsCanonical
    {
        get
        {
            var stage = 0;
            foreach (var entry in Entries)
            {
                var next = entry.IsInherited ? 2 : entry.IsDeny ? 0 : 1;
                if (next < stage)
                {
                    return false;
                }

                stage = next;
            }

            return true;
        }
    }

    /// <summary>Reads a descriptor; throws <see cref="FormatException"/> when it's malformed or has no DACL.</summary>
    public static SecurityDescriptorData Parse(byte[] descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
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

        var ownerOffset = Offset(span, 4);
        string? owner = null;
        if (ownerOffset != 0)
        {
            var length = 8 + (4 * span[ownerOffset + 1]);
            owner = ownerOffset + length <= span.Length
                ? SecurityIdentifiers.Text(span.Slice(ownerOffset, length).ToArray()) ?? throw new FormatException("The owner isn't a SID.")
                : throw new FormatException("The owner runs past the end of the security descriptor.");
        }

        var daclOffset = Offset(span, 16);
        if (daclOffset == 0)
        {
            throw new FormatException("The security descriptor has no DACL.");
        }

        var aclLength = BinaryPrimitives.ReadUInt16LittleEndian(span[(daclOffset + 2)..]);
        if (aclLength < 8 || daclOffset + aclLength > span.Length)
        {
            throw new FormatException("The DACL runs past the end of the security descriptor.");
        }

        var dacl = span.Slice(daclOffset, aclLength).ToArray();
        return new SecurityDescriptorData(control, owner, dacl, ReadEntries(dacl));
    }

    /// <summary>
    /// Whether <paramref name="other"/> has exactly this DACL and the same DACL flags: a write built from this read must not
    /// undo inheritance being turned on or off meanwhile, which can change the flags alone.
    /// </summary>
    public bool SameDacl(SecurityDescriptorData other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return (Control & DaclFlags) == (other.Control & DaclFlags) && Dacl.AsSpan().SequenceEqual(other.Dacl);
    }

    /// <summary>
    /// A self-relative descriptor holding only a DACL with <paramref name="entries"/> (and the owner, when given), with this
    /// descriptor's DACL flags (protected, auto-inherited). Written with the SD flags control set to the DACL, so the owner,
    /// group and auditing on the object stay as they are.
    /// </summary>
    public byte[] WithEntries(IReadOnlyList<AccessEntry> entries) => Build((ushort)(Control & DaclFlags), null, entries);

    /// <summary>A self-relative descriptor with an optional owner and a DACL of <paramref name="entries"/>.</summary>
    public static byte[] Build(ushort control, string? owner, IReadOnlyList<AccessEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var raw = entries.Select(entry => entry.ToBytes()).ToList();
        var aclLength = 8 + raw.Sum(bytes => bytes.Length);
        if (aclLength > ushort.MaxValue || entries.Count > ushort.MaxValue)
        {
            throw new InvalidOperationException("The permissions would be too large.");
        }

        var ownerBytes = owner is null ? null : SecurityIdentifiers.ToBytes(owner) ?? throw new ArgumentException("Not a SID.", nameof(owner));
        var result = new byte[HeaderLength + (ownerBytes?.Length ?? 0) + aclLength];
        result[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(2), (ushort)(control | SelfRelative | DaclPresent));
        var next = HeaderLength;
        if (ownerBytes is not null)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), (uint)next);
            ownerBytes.CopyTo(result, next);
            next += ownerBytes.Length;
        }

        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(16), (uint)next);
        result[next] = AclRevisionDs;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(next + 2), (ushort)aclLength);
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(next + 4), (ushort)entries.Count);
        var offset = next + 8;
        foreach (var bytes in raw)
        {
            bytes.CopyTo(result, offset);
            offset += bytes.Length;
        }

        return result;
    }

    /// <summary>An offset into the descriptor: 0 (not there), or past the header and room for at least 8 bytes.</summary>
    private static int Offset(ReadOnlySpan<byte> span, int field)
    {
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(span[field..]);
        return offset == 0 ? 0
            : offset >= HeaderLength && offset <= (uint)span.Length - 8 ? (int)offset
            : throw new FormatException("An offset points outside the security descriptor.");
    }

    private static List<AccessEntry> ReadEntries(byte[] acl)
    {
        var count = BinaryPrimitives.ReadUInt16LittleEndian(acl.AsSpan(4));
        var entries = new List<AccessEntry>(count);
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

            entries.Add(AccessEntry.Parse(acl.AsSpan(offset, size)));
            offset += size;
        }

        return entries;
    }
}
