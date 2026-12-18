using Ship.Channel;

namespace Ship.Portal.Queries;

/// <summary>
/// The objects an admin selected in a query's results for a bulk action. A selection belongs to one run of one query with
/// its parameters: running another query, changing a parameter or running it again empties it, and only another page of
/// the same results keeps it. While results load nothing can be selected or cleared, so rows still on screen from before
/// never end up in a bulk action.
/// </summary>
internal sealed class QuerySelection(int max)
{
    private readonly Dictionary<Guid, AdminObjectSummary> _items = [];
    private string? _run;

    public int Count => _items.Count;

    public IReadOnlyCollection<AdminObjectSummary> Items => _items.Values;

    /// <summary>Results are loading, so the selection can't change.</summary>
    public bool Frozen { get; private set; }

    /// <summary>Goes up each time the selection is emptied for another run, so a "select all" still going can tell.</summary>
    public int Version { get; private set; }

    public bool Contains(Guid id) => _items.ContainsKey(id);

    /// <summary>Results for <paramref name="query"/> (the spec's key) and run number <paramref name="run"/> start loading.</summary>
    public void Loading(string query, int run)
    {
        Frozen = true;
        var key = $"{query}\n{run}";
        if (_run != key)
        {
            _run = key;
            _items.Clear();
            Version++;
        }
    }

    public void Loaded() => Frozen = false;

    /// <summary>Adds an object; false when frozen or already at the most a bulk action changes.</summary>
    public bool Add(AdminObjectSummary item)
    {
        if (Frozen || (_items.Count >= max && !_items.ContainsKey(item.Id)))
        {
            return false;
        }

        _items[item.Id] = item;
        return true;
    }

    public void Remove(Guid id)
    {
        if (!Frozen)
        {
            _items.Remove(id);
        }
    }

    public void Clear()
    {
        if (!Frozen)
        {
            _items.Clear();
        }
    }
}
