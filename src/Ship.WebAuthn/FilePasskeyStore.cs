using System.Globalization;
using System.Text.Json;

namespace Ship.WebAuthn;

/// <summary>
/// One file per person, <c>&lt;id&gt;.bin</c>. The host says how a file is read and written, so it can encrypt it and keep it
/// private: whoever can write one can add their own passkey to that account.
/// </summary>
/// <param name="load">The file's content in clear, or null when there's none.</param>
/// <param name="save">Writes a file in one step, making its folder.</param>
public sealed class FilePasskeyStore(string folder, Func<string, byte[]?> load, Action<string, byte[]> save) : IPasskeyStore
{
    private const int Version = 1;

    private sealed record Stored(int Version, Guid User, IReadOnlyList<Passkey> Passkeys);

    public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<Passkey>>(() =>
        {
            if (load(FileFor(user)) is not { } bytes)
            {
                return [];
            }

            Stored? stored;
            try
            {
                stored = JsonSerializer.Deserialize<Stored>(bytes);
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("The stored passkeys can't be read.", ex);
            }

            // The ID is inside too, so a file renamed to someone else's gives them nothing.
            return stored is { Version: Version, Passkeys: { } passkeys } && stored.User == user &&
                   passkeys.All(passkey => passkey is { Id.Length: > 0, PublicKey.Length: > 0, Name: not null, SiteId: not null })
                ? passkeys
                : throw new InvalidDataException("The stored passkeys can't be read.");
        }, cancellationToken);

    public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkeys);
        return Task.Run(() =>
        {
            var path = FileFor(user);
            if (passkeys.Count > 0)
            {
                save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, passkeys)));
            }
            else if (File.Exists(path))
            {
                File.Delete(path);
            }
        }, cancellationToken);
    }

    private string FileFor(Guid user) => Path.Combine(folder, user.ToString("D", CultureInfo.InvariantCulture) + ".bin");
}
