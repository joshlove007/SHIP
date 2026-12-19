using System.Text.Json;
using Ship.Broker.Core;
using Ship.Ldap;

namespace Ship.Portal.Auth;

/// <summary>
/// The signed-in sessions as a small file in the portal's data folder (<c>sessions.json</c>), so they survive a restart of
/// the container. Holds no secrets: sessions are named by a hash of their id, never the id itself. The file is replaced in
/// one step, readable only by the app.
/// </summary>
internal sealed class SessionStore(string path)
{
    public const string FileName = "sessions.json";

    /// <summary>Far more than <see cref="SessionActivity.MaxSessions"/> sessions ever take; a bigger file isn't one SHIP wrote.</summary>
    private const long MaxFileBytes = 8 * 1024 * 1024;

    public string Path { get; } = path;

    /// <summary>
    /// The saved sessions, and when each account's sessions were last all ended; empty when there is no file. Throws when the
    /// file can't be read or isn't one SHIP wrote.
    /// </summary>
    public (IReadOnlyList<SessionRecord> Sessions, IReadOnlyDictionary<string, DateTimeOffset> Ended) Load()
    {
        try
        {
            using var stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxFileBytes)
            {
                throw new InvalidDataException("The file is larger than any session list SHIP writes.");
            }

            var file = JsonSerializer.Deserialize<StoredSessions>(stream);
            return file is { Version: 1, Sessions: { } sessions }
                ? (sessions, file.Ended ?? new Dictionary<string, DateTimeOffset>())
                : throw new InvalidDataException("The file isn't a SHIP session list.");
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return ([], new Dictionary<string, DateTimeOffset>());
        }
    }

    public void Save(IReadOnlyCollection<SessionRecord> sessions, IReadOnlyDictionary<string, DateTimeOffset> ended) =>
        StagedFile.Write(Path, JsonSerializer.SerializeToUtf8Bytes(new StoredSessions(1, [.. sessions], new Dictionary<string, DateTimeOffset>(ended))), PrivateFile.Create, PrivateFile.Secure);

    /// <summary>Removes the file, so a restart signs everyone out rather than bring back sessions that were ended.</summary>
    public void Delete() => File.Delete(Path);

    private sealed record StoredSessions(int Version, List<SessionRecord>? Sessions, Dictionary<string, DateTimeOffset>? Ended = null);
}

/// <summary>One signed-in session, as the portal remembers it.</summary>
/// <param name="Id">A hash of the portal session id (<see cref="SessionActivity.IdOf"/>); the id itself is only in the browser's cookie.</param>
/// <param name="Sid">The account's SID, as the broker reported it at sign-in.</param>
/// <param name="Account">The account's username, for the event log.</param>
/// <param name="Device">The browser and system, simplified from the User-Agent (<see cref="UserAgentText"/>).</param>
/// <param name="Address">The browser's address at sign-in, when known.</param>
/// <param name="Method">How the user signed in (<see cref="SignInMethods"/>).</param>
public sealed record SessionRecord(
    string Id, string Sid, string Account, string Device, string? Address, string Method, DateTimeOffset SignedInAt, DateTimeOffset LastSeen, DateTimeOffset ExpiresAt);

/// <summary>What the portal learns about a session when it signs in.</summary>
/// <param name="ProvedAt">When the sign-in's first step started; null skips the check against ended sessions (tests only).</param>
internal sealed record SessionDetails(
    string Sid, string Account, string Device, string? Address, string Method, DateTimeOffset ExpiresAt, DateTimeOffset? ProvedAt = null);
