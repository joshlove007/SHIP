namespace Ship.Portal.Embedding;

/// <summary>
/// What the host said about the surface on this live page (Dock 1.1 §8.3, <c>dock:context</c>): the subject of an
/// <c>admin.user</c> or <c>admin.group</c> surface, an objectGUID. A hint only: the page resolves it with the signed-in person's own rights.
/// </summary>
internal sealed class DockSurfaceContext
{
    /// <summary>Raised when the host sent a context.</summary>
    public event Action? Changed;

    /// <summary>Whether a context arrived at all.</summary>
    public bool Received { get; private set; }

    /// <summary>The subject the host's page is about, or null (none, or one that isn't a lower-case objectGUID).</summary>
    public Guid? Subject { get; private set; }

    /// <summary>Takes a context dock-ship.js already checked; checked again here, strictly.</summary>
    public void Set(string? subjectId)
    {
        Subject = ParseObjectGuid(subjectId);
        Received = true;
        Changed?.Invoke();
    }

    /// <summary>A <c>subject.id</c> (§6): an objectGUID in its 36-character lower-case form, or null for anything else.</summary>
    internal static Guid? ParseObjectGuid(string? text) =>
        text is { Length: 36 } && text.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or '-') &&
        Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty
            ? id
            : null;
}
