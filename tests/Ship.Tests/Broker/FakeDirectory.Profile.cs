using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Profile;
using Ship.Channel;

namespace Ship.Tests.Broker;

// Your own profile: an in-memory store of written attributes, with AD-style "the user may not write this" answers.
internal sealed partial class FakeDirectory : IProfileDirectory
{
    private readonly Dictionary<string, Dictionary<string, AttributeChange>> _written = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Attributes users may write on their own entry. Anything else gets insufficientAccessRights as the user.</summary>
    public HashSet<string> UserWritable { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ProfileAttributes.RecoveryEmail, ProfileAttributes.Mobile, ProfileAttributes.Photo, ProfileAttributes.Thumbnail,
    };

    /// <summary>When set, the broker's own writes get insufficientAccessRights too.</summary>
    public bool BrokerLacksRights { get; set; }

    /// <summary>Attributes whose values the directory refuses (a constraint violation).</summary>
    public HashSet<string> RefusedAttributes { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every write attempt, in order.</summary>
    public List<(string DistinguishedName, WriteAs WriteAs, string[] Attributes)> WriteAttempts { get; } = [];

    public Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(
        DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken)
    {
        lock (_written)
        {
            WriteAttempts.Add((account.DistinguishedName, writeAs, [.. changes.Select(change => change.Attribute)]));
            if (writeAs == WriteAs.User ? changes.Any(change => !UserWritable.Contains(change.Attribute)) : BrokerLacksRights)
            {
                return Task.FromResult(DirectoryWriteOutcome.InsufficientRights);
            }

            if (changes.Any(change => RefusedAttributes.Contains(change.Attribute)))
            {
                return Task.FromResult(DirectoryWriteOutcome.Refused);
            }

            if (!_written.TryGetValue(account.DistinguishedName, out var entry))
            {
                _written[account.DistinguishedName] = entry = new(StringComparer.OrdinalIgnoreCase);
            }

            foreach (var change in changes)
            {
                entry[change.Attribute] = change;
            }

            return Task.FromResult(DirectoryWriteOutcome.Written);
        }
    }

    /// <summary>What was last written to the attribute: null when never written, a change with no value when cleared.</summary>
    public AttributeChange? Written(DirectoryAccount account, string attribute)
    {
        lock (_written)
        {
            return _written.TryGetValue(account.DistinguishedName, out var entry) && entry.TryGetValue(attribute, out var change) ? change : null;
        }
    }

    private string? TextOf(DirectoryAccount account, string attribute, string? initial) =>
        Written(account, attribute) is { } change ? change.Text : initial;

    private string? PhotoOf(DirectoryAccount account) =>
        Written(account, ProfileAttributes.Photo) is { } change
            ? change.Binary is { } bytes ? PhotoData.ToDataUrl(bytes) : null
            : PhotoDataUrl;
}
