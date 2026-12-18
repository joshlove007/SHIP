using System.Buffers.Binary;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Changes an object's permissions (its DACL). Active Directory has no conditional write for nTSecurityDescriptor, and
/// writing one replaces the whole DACL, so a change made from an old copy would undo whatever anyone else changed since.
/// Each attempt therefore reads the DACL right before writing, makes the edit on that fresh copy (keeping every entry it
/// doesn't mean to change), writes only when the edit changes the object's own entries, and reads the result back. When
/// the object's own entries aren't what was written (someone wrote over it at the same moment), it starts again from a
/// fresh read, up to <see cref="MaxAttempts"/> times, and then reports a conflict.
/// </summary>
public static class DaclWrite
{
    public const int MaxAttempts = 3;

    /// <param name="read">Reads the object's security descriptor (DACL only, self-relative); null when it can't.</param>
    /// <param name="edit">The change, made on a fresh copy.</param>
    /// <param name="write">Writes the whole DACL.</param>
    /// <param name="unreadable">What to answer when <paramref name="read"/> finds nothing.</param>
    public static AdminChangeOutcome Apply(Func<byte[]?> read, Func<byte[], DaclEdit> edit, Action<byte[]> write, AdminChangeOutcome unreadable)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(edit);
        ArgumentNullException.ThrowIfNull(write);
        for (var attempt = 1; ; attempt++)
        {
            if (read() is not { } current)
            {
                return unreadable;
            }

            var change = edit(current);
            if (change.Updated is not { } updated)
            {
                return change.Outcome;
            }

            if (SameOwnEntries(current, updated))
            {
                return AdminChangeOutcome.Done;
            }

            write(updated);
            if (read() is { } written && SameOwnEntries(written, updated))
            {
                return AdminChangeOutcome.Done;
            }

            if (attempt >= MaxAttempts)
            {
                return AdminChangeOutcome.Conflict;
            }
        }
    }

    /// <summary>
    /// Whether two descriptors hold the same entries of the object's own (not inherited), in any order: Active Directory
    /// recomputes the inherited ones itself and may keep the entries in its own order.
    /// </summary>
    public static bool SameOwnEntries(byte[] first, byte[] second) =>
        OwnEntries(first).SequenceEqual(OwnEntries(second), StringComparer.Ordinal);

    private static IEnumerable<string> OwnEntries(byte[] descriptor)
    {
        // No DACL at all reads as no entries.
        if (descriptor.Length >= 20 &&
            ((BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(2)) & 0x0004) == 0 || BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16)) == 0))
        {
            return [];
        }

        return ChangePasswordRights.Read(descriptor).Dacl
            .Where(entry => !entry.IsInherited)
            .Select(entry => Convert.ToHexString(entry.Raw))
            .Order(StringComparer.Ordinal);
    }
}

/// <summary>What <see cref="DaclWrite.Apply"/>'s edit decided: the descriptor to write, or an answer without writing.</summary>
public readonly record struct DaclEdit(byte[]? Updated, AdminChangeOutcome Outcome)
{
    public static DaclEdit To(byte[] updated) => new(updated, AdminChangeOutcome.Done);

    public static DaclEdit Stop(AdminChangeOutcome outcome) => new(null, outcome);
}
