using System.Globalization;
using System.Text.Json;

namespace Ship.WebAuthn;

/// <summary>
/// One file per person, <c>&lt;id&gt;.bin</c>. The host says how a file is read and written, so it can encrypt it and keep it
/// private: whoever can write one can add their own passkey to that account.
/// </summary>
/// <remarks>
/// A credential ID is a key across every file: a save that brings in an ID another person's file already has is refused, and
/// the check and the save happen under one lock, so two saves can't both bring in the same ID. A file that can't be read
/// doesn't count as holding any ID: its passkeys can't be used to sign in either.
/// </remarks>
/// <param name="load">The file's content in clear, or null when there's none.</param>
/// <param name="save">Writes a file in one step, making its folder.</param>
public sealed class FilePasskeyStore(string folder, Func<string, byte[]?> load, Action<string, byte[]> save) : IPasskeyStore
{
    private const int Version = 1;
    private const string Extension = ".bin";

    private readonly Lock _gate = new();

    private sealed record Stored(int Version, Guid User, IReadOnlyList<Passkey> Passkeys);

    public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) =>
        Task.Run(() => Read(user), cancellationToken);

    public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(passkeys);
        return Task.Run(() =>
        {
            var path = FileFor(user);
            lock (_gate)
            {
                // Only IDs this person doesn't have yet are looked for elsewhere, so a sign-in's count update reads no other file.
                var own = ReadOrNone(user);
                var added = passkeys.Select(passkey => passkey.Id).Where(id => !own.Any(passkey => passkey.Id == id)).ToHashSet(StringComparer.Ordinal);
                if (added.Count > 0 && Others(user).Any(other => other.Any(passkey => added.Contains(passkey.Id))))
                {
                    throw new PasskeyIdTakenException();
                }

                if (passkeys.Count > 0)
                {
                    save(path, JsonSerializer.SerializeToUtf8Bytes(new Stored(Version, user, passkeys)));
                }
                else if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
        }, cancellationToken);
    }

    public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            lock (_gate)
            {
                return Others(Guid.Empty).Any(passkeys => passkeys.Any(passkey => passkey.Id == credentialId));
            }
        }, cancellationToken);

    private IReadOnlyList<Passkey> Read(Guid user)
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
    }

    private IReadOnlyList<Passkey> ReadOrNone(Guid user)
    {
        try
        {
            return Read(user);
        }
#pragma warning disable CA1031 // Damaged, or can't be decrypted: none of its passkeys can be used, so it holds no ID.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return [];
        }
    }

    // Everyone's passkeys but one person's, file by file.
    private IEnumerable<IReadOnlyList<Passkey>> Others(Guid except)
    {
        if (!Directory.Exists(folder))
        {
            yield break;
        }

        foreach (var path in Directory.EnumerateFiles(folder, "*" + Extension))
        {
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "D", out var user) && user != except)
            {
                yield return ReadOrNone(user);
            }
        }
    }

    private string FileFor(Guid user) => Path.Combine(folder, user.ToString("D", CultureInfo.InvariantCulture) + Extension);
}
