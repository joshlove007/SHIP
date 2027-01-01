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
/// that don't set the attribute). An admin's "This is a person" never overrides this.</item>
/// <item>service: the account SHIP sends mail with (the broker's <c>Mail</c> settings).</item>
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
    private Dictionary<Guid, bool>? _choices;

    [GeneratedRegex("^(MSOL|AAD)_[0-9a-f]{12}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EntraConnectName();

    [GeneratedRegex("^(no-?reply|do-?not-?reply|postmaster|mailer-daemon)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NoReplyName();

    // The text Entra Connect (and DirSync before it) writes on the account it makes.
    private static readonly string[] EntraConnectDescriptions =
    [
        "Account created by Microsoft Azure Active Directory Connect",
        "Account created by Microsoft Entra Connect",
        "Account created by the Windows Azure Active Directory Sync tool",
    ];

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
            _choices = choices;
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

        var account = MailAccount();
        var from = MailFrom();
        return user => Classify(user, choices.TryGetValue(user.Id, out var person) ? person : null, account, from);
    }

    /// <summary>The rules on their own (see the class), for tests and <see cref="KindOf"/>.</summary>
    public static string? Classify(FeedSourceUser user, bool? choice, string? mailAccount, string? mailFrom)
    {
        ArgumentNullException.ThrowIfNull(user);
        var sam = user.SamAccountName;
        if (user.CriticalSystemObject || sam.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase) || IsWellKnownRid(user.Sid))
        {
            return DirectoryFeedKinds.System;
        }

        if ((mailAccount is { Length: > 0 } && string.Equals(mailAccount, sam, StringComparison.OrdinalIgnoreCase)) ||
            (mailFrom is { Length: > 0 } && user.Mail is { Length: > 0 } && string.Equals(mailFrom, user.Mail, StringComparison.OrdinalIgnoreCase)))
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

    // The domain's SID with RID 500 to 504: Administrator, Guest, krbtgt, DefaultAccount, WDAGUtilityAccount.
    private static bool IsWellKnownRid(string sid) => sid.Split('-') is ["S", "1", "5", "21", _, _, _, "500" or "501" or "502" or "503" or "504"];

    private static string? LocalPart(string? mail) => mail?.IndexOf('@', StringComparison.Ordinal) is > 0 and var at ? mail[..at] : null;

    // The SMTP username as an account name: DOMAIN\name, name@domain and name alike.
    private string? MailAccount()
    {
        var username = mail?.CurrentValue.Username?.Trim();
        if (string.IsNullOrEmpty(username))
        {
            return null;
        }

        var slash = username.LastIndexOf('\\');
        var name = slash >= 0 ? username[(slash + 1)..] : username;
        return LocalPart(name) ?? name;
    }

    private string? MailFrom()
    {
        var from = mail?.CurrentValue.From?.Trim();
        if (string.IsNullOrEmpty(from))
        {
            return null;
        }

        // "SHIP <noreply@example.com>" or a bare address.
        var open = from.LastIndexOf('<');
        return open >= 0 && from.EndsWith('>') ? from[(open + 1)..^1].Trim() : from;
    }

    // Called under the lock. A file that can't be read counts as no choices for the feed (a person stays a person), and is
    // never overwritten by a later save until it can be read again.
    private Dictionary<Guid, bool> Load()
    {
        if (_choices is not null)
        {
            return _choices;
        }

        var text = store.Read();
        if (text is null)
        {
            return _choices = [];
        }

        var file = JsonSerializer.Deserialize<ChoicesFile>(text, Json) ?? throw new InvalidDataException("person-kinds.json is empty.");
        var choices = new Dictionary<Guid, bool>();
        foreach (var id in file.NotPeople ?? [])
        {
            choices[id] = false;
        }

        foreach (var id in file.People ?? [])
        {
            choices[id] = true;
        }

        return _choices = choices;
    }

    private sealed record ChoicesFile(string Version, IReadOnlyList<Guid>? People, IReadOnlyList<Guid>? NotPeople);
}
