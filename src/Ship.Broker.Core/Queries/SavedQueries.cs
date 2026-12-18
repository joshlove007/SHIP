using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Queries admins save: personal ones (only their owner sees them) and shared ones (every admin sees and may change them;
/// only the owner can make one personal again). Changes are read-modify-write under one lock, and a document that can't be
/// read is never written over.
/// </summary>
internal sealed partial class SavedQueries(ISavedQueryStore store, TimeProvider timeProvider) : IDisposable
{
    public const int MaxPersonal = 50;
    public const int MaxShared = 200;

    private static readonly JsonSerializerOptions Json = CreateJsonOptions();

    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>The queries <paramref name="admin"/> can see: their own and the shared ones, by name.</summary>
    /// <exception cref="SavedQueryStoreException">The document can't be read.</exception>
    public async Task<IReadOnlyList<SavedQueryRecord>> VisibleAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var all = await ReadAllAsync(cancellationToken);
        return [.. all.Where(query => IsVisible(query, admin)).OrderBy(query => query.Name, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <exception cref="SavedQueryStoreException">The document can't be read.</exception>
    public async Task<SavedQueryRecord?> FindAsync(DirectoryAccount admin, Guid id, CancellationToken cancellationToken) =>
        (await VisibleAsync(admin, cancellationToken)).FirstOrDefault(query => query.Id == id);

    /// <summary>Saves a new query (<paramref name="id"/> null) or changes one the admin can see. The definition is already checked.</summary>
    /// <exception cref="SavedQueryStoreException">The document can't be read or written.</exception>
    public async Task<(SavedQueryRecord? Saved, string? ErrorCode, string? Message)> SaveAsync(
        DirectoryAccount admin, Guid? id, string name, string? description, bool shared, AdminCustomQuery definition, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var all = await ReadAllAsync(cancellationToken);
            var index = id is { } existingId ? all.FindIndex(query => query.Id == existingId && IsVisible(query, admin)) : -1;
            if (id is not null && index < 0)
            {
                return (null, AdminQueryErrorCodes.UnknownQuery, "That saved query doesn't exist anymore.");
            }

            var existing = index >= 0 ? all[index] : null;
            if (existing is not null && existing.Shared && !shared && !IsOwner(existing, admin))
            {
                return (null, AdminQueryErrorCodes.InvalidQuery, $"Only {existing.OwnerName}, who saved it, can make this query personal again.");
            }

            var owner = existing?.OwnerSid ?? admin.Sid;
            if (shared && existing?.Shared != true && all.Count(query => query.Shared) >= MaxShared)
            {
                return (null, AdminQueryErrorCodes.LimitReached, $"There are already {MaxShared} shared queries. Delete some first.");
            }

            if (!shared && existing?.Shared != false && all.Count(query => !query.Shared && SameSid(query.OwnerSid, owner)) >= MaxPersonal)
            {
                return (null, AdminQueryErrorCodes.LimitReached, $"You already have {MaxPersonal} personal queries. Delete some first.");
            }

            var saved = new SavedQueryRecord(
                existing?.Id ?? Guid.NewGuid(), name, description, shared, owner, existing?.OwnerName ?? admin.SamAccountName, timeProvider.GetUtcNow(), definition);
            if (existing is null)
            {
                all.Add(saved);
            }
            else
            {
                all[index] = saved;
            }

            await WriteAllAsync(all, cancellationToken);
            return (saved, null, null);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Deletes a query the admin can see; the deleted query, or null when there's no such query.</summary>
    /// <exception cref="SavedQueryStoreException">The document can't be read or written.</exception>
    public async Task<SavedQueryRecord?> DeleteAsync(DirectoryAccount admin, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var all = await ReadAllAsync(cancellationToken);
            var index = all.FindIndex(query => query.Id == id && IsVisible(query, admin));
            if (index < 0)
            {
                return null;
            }

            var deleted = all[index];
            all.RemoveAt(index);
            await WriteAllAsync(all, cancellationToken);
            return deleted;
        }
        finally
        {
            _gate.Release();
        }
    }

    public static AdminSavedQuery ToContract(SavedQueryRecord query, DirectoryAccount admin)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(admin);
        return new AdminSavedQuery(query.Id, query.Name, query.Description, query.Shared, query.OwnerName, IsOwner(query, admin), query.Definition, query.Updated);
    }

    /// <summary>A name or description from the portal, trimmed; null when it doesn't fit.</summary>
    public static string? CleanText(string? text, int maxLength, bool required)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return required ? null : string.Empty;
        }

        return text.Length <= maxLength && !text.Any(char.IsControl) ? text : null;
    }

    public void Dispose() => _gate.Dispose();

    private static bool IsVisible(SavedQueryRecord query, DirectoryAccount admin) => query.Shared || IsOwner(query, admin);

    private static bool IsOwner(SavedQueryRecord query, DirectoryAccount admin) => SameSid(query.OwnerSid, admin.Sid);

    private static bool SameSid(string first, string second) => string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    private async Task<List<SavedQueryRecord>> ReadAllAsync(CancellationToken cancellationToken)
    {
        string? text;
        try
        {
            text = await store.ReadAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new SavedQueryStoreException("The saved queries file can't be read: " + ex.Message, ex);
        }

        if (text is null)
        {
            return [];
        }

        Document? document;
        try
        {
            document = JsonSerializer.Deserialize<Document>(text, Json);
        }
        catch (JsonException ex)
        {
            throw new SavedQueryStoreException("The saved queries file isn't valid: " + ex.Message, ex);
        }

        var queries = document?.Queries?.ToList();
        if (queries is null || queries.Any(query => query is null || query.Id == Guid.Empty || CleanText(query.Name, AdminQuerySaveRequest.MaxNameLength, required: true) is null ||
                query.Definition is null || query.OwnerName is null || query.OwnerSid is null || !Sid().IsMatch(query.OwnerSid)) ||
            queries.Select(query => query.Id).Distinct().Count() != queries.Count)
        {
            throw new SavedQueryStoreException("The saved queries file isn't valid: every query needs a unique ID, a name, an owner and a definition.");
        }

        return queries;
    }

    private async Task WriteAllAsync(List<SavedQueryRecord> queries, CancellationToken cancellationToken)
    {
        var text = JsonSerializer.Serialize(new Document(queries), Json);
        try
        {
            await store.WriteAsync(text, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new SavedQueryStoreException("The saved queries file can't be written: " + ex.Message, ex);
        }
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
        };
        options.Converters.Add(new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false));
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }

    private sealed record Document(IReadOnlyList<SavedQueryRecord> Queries);

    [GeneratedRegex(@"\AS-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Sid();
}
