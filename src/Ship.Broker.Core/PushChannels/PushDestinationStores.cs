using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// Keeps a user's sealed push destination (<see cref="PushDestinationSeal"/>), one opaque value per user. The broker picks
/// the store from <see cref="PushChannelsPolicy.Storage"/>.
/// </summary>
public interface IPushDestinationStore
{
    PushDestinationStorage Storage { get; }

    /// <summary>The stored value, or null when the user has none. Reads with the broker's own rights.</summary>
    Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>Replaces the stored value, or removes it when <paramref name="value"/> is null. False when the store refused it.</summary>
    Task<bool> WriteAsync(DirectoryAccount account, string? value, CancellationToken cancellationToken);
}

/// <summary>
/// Destinations in files (<see cref="PushDestinationStorage.BrokerFiles"/>): <c>&lt;SID&gt;.bin</c> in one folder, one per
/// user. How the content is protected is the host's: on a DC, DPAPI and a file only SYSTEM and Administrators can open.
/// </summary>
/// <param name="load">Reads and decrypts a file, or null when there is none.</param>
/// <param name="save">Encrypts and writes a file, replacing it in one step. The folder exists by then.</param>
public partial class PushDestinationFileStore(string directory, Func<string, byte[]?> load, Action<string, byte[]> save) : IPushDestinationStore
{
    public PushDestinationStorage Storage => PushDestinationStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => load(FileFor(account)) is { } bytes ? Encoding.UTF8.GetString(bytes) : null, cancellationToken);

    public Task<bool> WriteAsync(DirectoryAccount account, string? value, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var path = FileFor(account);
            if (value is null)
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            else
            {
                Directory.CreateDirectory(directory);
                save(path, Encoding.UTF8.GetBytes(value));
            }

            return true;
        }, cancellationToken);

    // Only a well-formed SID (digits and dashes) ever reaches the file name.
    private string FileFor(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        return Sid().IsMatch(account.Sid)
            ? Path.Combine(directory, account.Sid.ToUpperInvariant() + ".bin")
            : throw new ArgumentException("The account's SID isn't a SID.", nameof(account));
    }

    [GeneratedRegex(@"\AS-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Sid();
}

/// <summary>
/// Destinations in an attribute on the user (<see cref="PushChannelsPolicy.Attribute"/>), read and written with the broker's
/// rights through the same directory calls authenticators use. The value is sealed to the account, so a user who can write
/// the attribute themselves can't put a destination there SHIP would accept: only one they once confirmed, or none.
/// </summary>
public sealed class DirectoryPushDestinationStore(
    IAuthenticatorDirectory directory,
    IOptionsMonitor<PushChannelsPolicy> policy,
    IOptionsMonitor<AuthenticatorPolicy> authenticator,
    IOptionsMonitor<Questions.SecurityQuestionsPolicy> questions) : IPushDestinationStore
{
    public PushDestinationStorage Storage => PushDestinationStorage.DirectoryAttribute;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var values = await directory.ReadAuthenticatorAsync(account, Attribute(), cancellationToken);
        // More than one value is nothing SHIP wrote: it doesn't pick one.
        return values.Count switch
        {
            0 => null,
            1 => values[0],
            _ => throw new InvalidOperationException("The push destination attribute has more than one value."),
        };
    }

    public async Task<bool> WriteAsync(DirectoryAccount account, string? value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        return await directory.WriteAuthenticatorAsync(account, Attribute(), value, account, WriteAs.Broker, cancellationToken) == DirectoryWriteOutcome.Written;
    }

    // Settings refuses an attribute authenticators or answers are kept in (PushAttributeCheck); this also covers a hand edit
    // of policy.json, and settings it can't read, so a destination never overwrites (or reads) theirs.
    private string Attribute()
    {
        var name = policy.CurrentValue.ValidAttribute ??
            throw new InvalidOperationException($"{PushChannelsPolicy.SectionName}:Attribute in {BrokerPolicy.FileName} isn't a valid attribute name.");
        var authenticatorNow = authenticator.CurrentOrNull();
        var questionsNow = questions.CurrentOrNull();
        if (authenticatorNow is null || questionsNow is null)
        {
            throw new InvalidOperationException("the Authenticator or SecurityQuestions settings can't be read, so the attribute can't be checked against theirs");
        }

        return PushAttributeCheck.Same(name, authenticatorNow.Attribute) || PushAttributeCheck.Same(name, questionsNow.Attribute)
            ? throw new InvalidOperationException($"{PushChannelsPolicy.SectionName}:Attribute is the attribute authenticators or security answers are kept in")
            : name;
    }
}
