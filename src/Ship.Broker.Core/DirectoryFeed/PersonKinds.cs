using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Channel;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// Where the admins' "This is a person" and "Not a person" choices are kept: <c>person-kinds.json</c> in the broker's data
/// folder, memory in tests.
/// </summary>
public interface IPersonKindStore
{
    /// <summary>The saved text, or null only when nothing was saved yet.</summary>
    string? Read();

    /// <summary>Replaces what's saved, in one step.</summary>
    void Write(string text);
}

/// <summary>Keeps the choices in memory, for tests and hosts without a data folder.</summary>
public sealed class InMemoryPersonKindStore : IPersonKindStore
{
    private readonly Lock _gate = new();
    private string? _text;

    public string? Read()
    {
        lock (_gate)
        {
            return _text;
        }
    }

    public void Write(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        lock (_gate)
        {
            _text = text;
        }
    }
}

/// <summary>
/// What the directory feed tells apps each user is (C24 revision 1.1, <see cref="DirectoryFeedKinds"/>): a display hint, never
/// access. First match wins:
/// <list type="number">
/// <item>system: <c>isCriticalSystemObject</c>, a <c>krbtgt_</c> name, or one of the well-known RIDs 500 to 504 (for directories
/// that don't set the attribute). An admin's "This is a person" overrides this for the built-in Administrator (RID 500) only.</item>
/// <item>service: the account SHIP signs in to SMTP with (the broker's <c>Mail:Username</c>): a name@domain login matches the
/// account's mail or UPN, DOMAIN\name or a bare name its sAMAccountName. The From address is not a rule.</item>
/// <item>an admin's choice: "This is a person" or "Not a person" (service).</item>
/// <item>service: Entra Connect's connector account (<c>MSOL_</c> and 12 hexadecimal digits, or the description it writes),
/// and the legacy <c>AAD_</c> one the same way.</item>
/// <item>service: an account with a <c>servicePrincipalName</c>.</item>
/// <item>service: a no-reply name (the account name, or the local part of its mail address).</item>
/// <item>otherwise a person. A mailbox with no first or last name is deliberately not a rule: real people often have only a
/// display name.</item>
/// </list>
/// </summary>
public sealed partial class PersonKinds(IPersonKindStore store, IOptionsMonitor<MailPolicy>? mail = null)
{
    private const string FileVersion = "1";
    private const int MaxEntries = 10_000;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private readonly Lock _gate = new();

    [GeneratedRegex("^(MSOL|AAD)_[0-9a-f]{12}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EntraConnectName();

    [GeneratedRegex("^(noreply|no-reply|donotreply|do-not-reply|postmaster|mailer-daemon)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NoReplyName();

    // The text Entra Connect (and DirSync before it) writes on the account it makes.
    private static readonly string[] EntraConnectDescriptions =
    [
        "Account created by Microsoft Azure Active Directory Connect",
        "Account created by Microsoft Entra Connect",
        "Account created by the Windows Azure Active Directory Sync tool",
    ];

    /// <summary>Why the saved choices can't be read now, or null when they can. For a clear refusal before a save.</summary>
    public string? Unreadable()
    {
        lock (_gate)
        {
            try
            {
                Load();
                return null;
            }
#pragma warning disable CA1031 // Said to the admin; the file is left as it is.
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
#pragma warning restore CA1031
            {
                return ex.Message;
            }
        }
    }

    /// <summary>An admin's choice for the account: true a person, false not a person, null SHIP's rules.</summary>
    public bool? Choice(Guid id)
    {
        lock (_gate)
        {
            try
            {
                return Load().TryGetValue(id, out var person) ? person : null;
            }
#pragma warning disable CA1031 // A file that can't be read means no choices for the feed; saving one is refused until it can be.
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
#pragma warning restore CA1031
            {
                return null;
            }
        }
    }

    /// <summary>Saves an admin's choice (null takes it away), in one step.</summary>
    /// <exception cref="InvalidOperationException">Too many choices to keep.</exception>
    public void SetChoice(Guid id, bool? person)
    {
        lock (_gate)
        {
            var choices = new Dictionary<Guid, bool>(Load());
            if (person is { } value)
            {
                if (!choices.ContainsKey(id) && choices.Count >= MaxEntries)
                {
                    throw new InvalidOperationException($"SHIP keeps at most {MaxEntries} of these choices.");
                }

                choices[id] = value;
            }
            else
            {
                choices.Remove(id);
            }

            var file = new ChoicesFile(FileVersion, [.. choices.Where(pair => pair.Value).Select(pair => pair.Key).Order()],
                [.. choices.Where(pair => !pair.Value).Select(pair => pair.Key).Order()]);
            store.Write(JsonSerializer.Serialize(file, Json));
        }
    }

    /// <summary>
    /// The rules as they stand now, for one read of the feed: the choices and mail settings are read once, not per user. The
    /// function gives null for a person (left out on the wire).
    /// </summary>
    public Func<FeedSourceUser, string?> Rules()
    {
        Dictionary<Guid, bool> choices;
        lock (_gate)
        {
            try
            {
                choices = Load();
            }
#pragma warning disable CA1031 // A file that can't be read means no choices for the feed; saving one is refused until it can be.
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
#pragma warning restore CA1031
            {
                choices = [];
            }
        }

        var login = MailSettings()?.Username;
        return user => Classify(user, choices.TryGetValue(user.Id, out var person) ? person : null, login);
    }

    /// <summary>The rules on their own (see the class), for tests and <see cref="KindOf"/>.</summary>
    public static string? Classify(FeedSourceUser user, bool? choice, string? mailLogin)
    {
        ArgumentNullException.ThrowIfNull(user);
        var sam = user.SamAccountName;
        // The built-in Administrator (RID 500) is often a real person's account in a small domain, so "This is a person" may
        // override rule 1 for it, and only for it.
        var administratorPerson = choice == true && Rid(user.Sid) == "500";
        if (!administratorPerson && (user.CriticalSystemObject || sam.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase) || IsWellKnownRid(user.Sid)))
        {
            return DirectoryFeedKinds.System;
        }

        if (IsMailLogin(user, mailLogin))
        {
            return DirectoryFeedKinds.Service;
        }

        switch (choice)
        {
            case true:
                return null;
            case false:
                return DirectoryFeedKinds.Service;
        }

        var local = LocalPart(user.Mail);
        if (EntraConnectName().IsMatch(sam) ||
            (user.Description is { } description && EntraConnectDescriptions.Any(text => description.StartsWith(text, StringComparison.OrdinalIgnoreCase))) ||
            user.ServicePrincipal ||
            NoReplyName().IsMatch(sam) || (local is not null && NoReplyName().IsMatch(local)))
        {
            return DirectoryFeedKinds.Service;
        }

        return null;
    }

    // The account SHIP signs in to SMTP with. name@domain is a whole address, so it matches the account's mail or UPN, never a
    // same-named account (sending through Gmail as ann@example.com mustn't make the domain's ann a service). DOMAIN\name and a
    // bare name match sAMAccountName.
    private static bool IsMailLogin(FeedSourceUser user, string? login)
    {
        if (string.IsNullOrWhiteSpace(login))
        {
            return false;
        }

        login = login.Trim();
        if (login.Contains('@', StringComparison.Ordinal))
        {
            return string.Equals(login, user.Mail, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(login, user.UserPrincipalName, StringComparison.OrdinalIgnoreCase);
        }

        var slash = login.LastIndexOf('\\');
        return string.Equals(slash >= 0 ? login[(slash + 1)..] : login, user.SamAccountName, StringComparison.OrdinalIgnoreCase);
    }

    // The domain's SID with RID 500 to 504: Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount.
    private static string? Rid(string sid) => sid.Split('-') is ["S", "1", "5", "21", _, _, _, var rid] ? rid : null;

    private static bool IsWellKnownRid(string sid) => sid.Split('-') is ["S", "1", "5", "21", _, _, _, "500" or "501" or "502" or "503" or "504"];

    private static string? LocalPart(string? mail) => mail?.IndexOf('@', StringComparison.Ordinal) is > 0 and var at ? mail[..at] : null;

    // A Mail section that can't be used is no mail account: the other rules still apply, and the feed still refreshes.
    private MailPolicy? MailSettings() => mail?.CurrentOrNull();

    // Called under the lock, and read from the store every time (once per rules snapshot, once per save), so a file that was
    // damaged or replaced meanwhile is noticed. One that can't be read, or has a version this SHIP doesn't know, throws: the
    // feed then counts no choices (a person stays a person) and a save is refused, so the file is never overwritten.
    private Dictionary<Guid, bool> Load()
    {
        var text = store.Read();
        if (text is null)
        {
            return [];
        }

        ChoicesFile? file;
        try
        {
            file = JsonSerializer.Deserialize<ChoicesFile>(text, Json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("person-kinds.json isn't valid JSON.", ex);
        }

        if (file is null)
        {
            throw new InvalidDataException("person-kinds.json is empty.");
        }

        if (file.Version != FileVersion)
        {
            throw new InvalidDataException($"person-kinds.json has version {file.Version ?? "(none)"}, not {FileVersion}.");
        }

        var choices = new Dictionary<Guid, bool>();
        foreach (var id in file.NotPeople ?? [])
        {
            choices[id] = false;
        }

        // Both recorded (a hand-edited file): "This is a person" wins.
        foreach (var id in file.People ?? [])
        {
            choices[id] = true;
        }

        return choices;
    }

    private sealed record ChoicesFile(string? Version, IReadOnlyList<Guid>? People, IReadOnlyList<Guid>? NotPeople);
}
