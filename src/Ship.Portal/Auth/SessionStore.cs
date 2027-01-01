using System.Text.Json;
using Ship.Broker.Core;
using Ship.Ldap;

namespace Ship.Portal.Auth;

/// <summary>
/// The signed-in sessions as a small file in the portal's data folder (<c>sessions.json</c>), so they survive a restart of
/// the container. Holds no secrets: sessions are named by a hash of their id, never the id itself. The file is replaced in
/// one step, readable only by the app.
/// </summary>
internal class SessionStore(string path)
{
    public const string FileName = "sessions.json";

    /// <summary>
    /// The largest list read back, and written. Everything in it is bounded (<see cref="SessionActivity.MaxSessions"/> sessions
    /// of at most <see cref="SessionActivity.MaxOidcClients"/> apps each, and at most <see cref="SessionActivity.MaxEndedMarks"/>
    /// of each kind of mark), and the fullest list SHIP can write is well under it, so no app a session signed in to is ever
    /// dropped to make it fit.
    /// </summary>
    internal const long MaxFileBytes = 32 * 1024 * 1024;

    /// <summary>
    /// How long to wait before each further try of a save. Something else holding the file for a moment (an antivirus scan, a
    /// backup) makes a replace fail on Windows; trying again a little later usually works.
    /// </summary>
    private static readonly TimeSpan[] SaveRetryDelays = [TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(80)];

    public string Path { get; } = path;

    /// <summary>
    /// A file of its own (<c>sessions.json.ended</c>) that says sessions ended after the list was last saved: written when
    /// neither saving nor removing the list worked, so the next start ignores the list rather than bring those sessions back.
    /// </summary>
    public string EndedMarkerPath => Path + ".ended";

    /// <summary>
    /// The saved sessions, when each account's sessions were last all ended, before when no sign-in under way may finish at
    /// all (after a list that couldn't be used), and the accounts no silent sign-in may open
    /// (<see cref="SessionActivity.NeedsClick"/>); empty when there is no file. Throws when the file can't be read, isn't one
    /// SHIP wrote, or sessions ended after it was saved (<see cref="EndedMarkerPath"/>).
    /// </summary>
    public (IReadOnlyList<SessionRecord> Sessions, IReadOnlyDictionary<string, DateTimeOffset> Ended, DateTimeOffset? EverythingEnded,
        IReadOnlyDictionary<string, DateTimeOffset> NeedClick) Load()
    {
        if (File.Exists(EndedMarkerPath))
        {
            throw new InvalidDataException("Sessions ended after the list was last saved, so it can't be trusted.");
        }

        try
        {
            using var stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (stream.Length > MaxFileBytes)
            {
                throw new InvalidDataException("The file is larger than any session list SHIP writes.");
            }

            var file = JsonSerializer.Deserialize<StoredSessions>(stream);
            return file is { Version: 1, Sessions: { } sessions }
                ? (sessions, file.Ended ?? new Dictionary<string, DateTimeOffset>(), file.EverythingEnded, file.NeedClick ?? new Dictionary<string, DateTimeOffset>())
                : throw new InvalidDataException("The file isn't a SHIP session list.");
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return ([], new Dictionary<string, DateTimeOffset>(), null, new Dictionary<string, DateTimeOffset>());
        }
    }

    /// <summary>
    /// Replaces the file, trying again briefly when it's held by something else for a moment, then removes the
    /// <see cref="EndedMarkerPath"/> marker, since the list is current again. Throws when either can't be done.
    /// </summary>
    public virtual void Save(
        IReadOnlyCollection<SessionRecord> sessions, IReadOnlyDictionary<string, DateTimeOffset> ended, DateTimeOffset? everythingEnded,
        IReadOnlyDictionary<string, DateTimeOffset> needClick)
    {
        var content = JsonSerializer.SerializeToUtf8Bytes(new StoredSessions(
            1, [.. sessions], new Dictionary<string, DateTimeOffset>(ended), everythingEnded, new Dictionary<string, DateTimeOffset>(needClick)));
        // Never one that Load would refuse, which would sign everyone out at the next start: a failed save (the caller marks
        // the list as not current) says so instead.
        if (content.Length > MaxFileBytes)
        {
            throw new IOException($"The session list would be {content.Length} bytes, more than the {MaxFileBytes} it can be read back with.");
        }

        for (var attempt = 0; ; attempt++)
        {
            try
            {
                StagedFile.Write(Path, content, PrivateFile.Create, PrivateFile.Secure);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < SaveRetryDelays.Length)
            {
                Thread.Sleep(SaveRetryDelays[attempt]);
            }
        }

        File.Delete(EndedMarkerPath);
    }

    /// <summary>Removes the file, so a restart signs everyone out rather than bring back sessions that were ended.</summary>
    public virtual void Delete() => File.Delete(Path);

    /// <summary>Writes the <see cref="EndedMarkerPath"/> marker, when neither saving nor removing the list worked.</summary>
    public void MarkEnded()
    {
        if (!File.Exists(EndedMarkerPath))
        {
            PrivateFile.Create(EndedMarkerPath).Dispose();
        }
    }

    private sealed record StoredSessions(
        int Version, List<SessionRecord>? Sessions, Dictionary<string, DateTimeOffset>? Ended = null, DateTimeOffset? EverythingEnded = null,
        Dictionary<string, DateTimeOffset>? NeedClick = null);
}

/// <summary>One signed-in session, as the portal remembers it.</summary>
/// <param name="Id">A hash of the portal session id (<see cref="SessionActivity.IdOf"/>); the id itself is only in the browser's cookie.</param>
/// <param name="Sid">The account's SID, as the broker reported it at sign-in.</param>
/// <param name="Account">The account's username, for the event log.</param>
/// <param name="Device">The browser and system, simplified from the User-Agent (<see cref="UserAgentText"/>).</param>
/// <param name="Address">The browser's address at sign-in, when known.</param>
/// <param name="Method">How the user signed in (<see cref="SignInMethods"/>).</param>
/// <param name="OidcClients">
/// The apps this session signed in to with "Sign in with SHIP", by client ID, so they can be told when it ends (back-channel
/// logout). Null for none.
/// </param>
public sealed record SessionRecord(
    string Id, string Sid, string Account, string Device, string? Address, string Method, DateTimeOffset SignedInAt, DateTimeOffset LastSeen, DateTimeOffset ExpiresAt,
    IReadOnlyList<string>? OidcClients = null);

/// <summary>What the portal learns about a session when it signs in.</summary>
/// <param name="ProvedAt">When the sign-in's first step started; null skips the check against ended sessions (tests only).</param>
/// <param name="Silent">
/// Made without a click: refused when the account needs one (<see cref="SessionActivity.NeedsClick"/>), which any other
/// sign-in settles.
/// </param>
internal sealed record SessionDetails(
    string Sid, string Account, string Device, string? Address, string Method, DateTimeOffset ExpiresAt, DateTimeOffset? ProvedAt = null, bool Silent = false);
