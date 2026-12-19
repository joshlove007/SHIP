namespace Ship.Broker.Core.Admin;

/// <summary>
/// Changes an object's permissions (its DACL). Active Directory has no conditional write for nTSecurityDescriptor, and
/// writing one replaces the whole DACL, so a change made from an old copy would undo whatever anyone else changed since.
/// Each attempt therefore reads the DACL right before writing, makes the edit on that fresh copy (keeping every entry it
/// doesn't mean to change), writes only when the edit changes the object's own entries, and reads the result back. When
/// the object's own entries aren't what was written (someone wrote over it at the same moment), it starts again from a
/// fresh read, up to <see cref="MaxAttempts"/> times, and then reports a conflict (or, for a caller that asks, answers
/// right away that the write couldn't be verified). A write that can't be read back at all is
/// <see cref="AdminChangeOutcome.Unverified"/>: it was made, so it's never reported as failed. Within this broker, changes to one
/// object's permissions (cannot change password, deletion protection) take turns, so one can't write back a copy read
/// before another's write and undo it unseen; another tool writing at the same moment still can.
/// </summary>
public static class DaclWrite
{
    public const int MaxAttempts = 3;

    // One lock per stripe of objects: bounded, and two objects sharing a stripe only wait for each other.
    private static readonly Lock[] Stripes = [.. Enumerable.Range(0, 64).Select(_ => new Lock())];

    /// <param name="read">Reads the object's security descriptor (DACL only, self-relative); null when it can't.</param>
    /// <param name="edit">The change, made on a fresh copy.</param>
    /// <param name="write">Writes the whole DACL.</param>
    /// <param name="unreadable">What to answer when <paramref name="read"/> finds nothing.</param>
    /// <param name="target">The object whose permissions change.</param>
    /// <param name="unverified">
    /// When set, what to answer right away when a write's read-back is missing, differs or fails, instead of trying again from a
    /// fresh read: for an edit that only applies to the DACL it was planned on, where a fresh read after its own write would
    /// look like someone else's change.
    /// </param>
    public static AdminChangeOutcome Apply(
        Guid target, Func<byte[]?> read, Func<byte[], DaclEdit> edit, Action<byte[]> write, AdminChangeOutcome unreadable, AdminChangeOutcome? unverified = null)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(edit);
        ArgumentNullException.ThrowIfNull(write);
        lock (Stripes[(target.GetHashCode() & int.MaxValue) % Stripes.Length])
        {
            return ApplyLocked(read, edit, write, unreadable, unverified);
        }
    }

    private static AdminChangeOutcome ApplyLocked(
        Func<byte[]?> read, Func<byte[], DaclEdit> edit, Action<byte[]> write, AdminChangeOutcome unreadable, AdminChangeOutcome? unverified)
    {
        if (read() is not { } current)
        {
            return unreadable;
        }

        for (var attempt = 1; ; attempt++)
        {
            DaclEdit change;
            bool unchanged;
            try
            {
                change = edit(current);
                unchanged = change.Updated is { } planned && SameOwnEntries(current, planned);
            }
            catch (Exception ex) when (attempt > 1 && ex is not OperationCanceledException)
            {
                // A retry's fresh copy that can't be edited (a descriptor that doesn't parse, say): the earlier write was made,
                // so it's "written but not verified", never a failure.
                return AdminChangeOutcome.Unverified;
            }

            if (change.Updated is not { } updated)
            {
                // The same when the edit itself answers that it failed on that copy.
                return attempt > 1 && change.Outcome == AdminChangeOutcome.Failed ? AdminChangeOutcome.Unverified : change.Outcome;
            }

            if (unchanged)
            {
                return AdminChangeOutcome.Done;
            }

            write(updated);

            // The write was made, so reading it back failing (a dropped connection, the object deleted meanwhile, a descriptor
            // that doesn't parse) is "written but not verified", never a failure: the change mustn't be reported as not made.
            byte[]? readBack;
            bool same;
            try
            {
                readBack = read();
                same = readBack is not null && SameOwnEntries(readBack, updated);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                readBack = null;
                same = false;
            }

            if (readBack is null)
            {
                return unverified ?? AdminChangeOutcome.Unverified;
            }

            if (same)
            {
                return AdminChangeOutcome.Done;
            }

            if (unverified is { } answer)
            {
                return answer;
            }

            if (attempt >= MaxAttempts)
            {
                return AdminChangeOutcome.Conflict;
            }

            // Someone wrote over it at the same moment: the edit is made again on a fresh read, so whatever else they changed
            // by then is kept. This write was made, so that read failing is still "written but not verified".
            byte[]? fresh;
            try
            {
                fresh = read();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                fresh = null;
            }

            if (fresh is null)
            {
                return AdminChangeOutcome.Unverified;
            }

            current = fresh;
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
        if (!ChangePasswordRights.HasDacl(descriptor))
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
