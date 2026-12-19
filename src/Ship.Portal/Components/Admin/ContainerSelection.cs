using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// The objects selected in a list. A selection belongs to the view on screen (container or search, filter, Advanced and
/// page): loading another view empties it, and loading the same one again keeps what's still there, as the refreshed
/// objects (matched by objectGUID, since a renamed or disabled object is a different record). Nothing can be done with it
/// while a view loads or after one failed to.
/// </summary>
internal class ListSelection<T>(Func<T, Guid> id)
{
    private string? _shown;
    private string? _loading;

    public HashSet<T> Selected { get; set; } = [];

    public bool Failed { get; private set; }

    /// <summary>The selection is of the view on screen, loaded and current, so it can be acted on.</summary>
    public bool CanAct => _loading is null && !Failed && _shown is not null;

    /// <summary>The view with <paramref name="key"/> starts loading.</summary>
    public void Loading(string key)
    {
        _loading = key;
        Failed = false;
        if (key != _shown)
        {
            Selected = [];
        }
    }

    /// <summary>The view with <paramref name="key"/> loaded and shows <paramref name="items"/>.</summary>
    public void Loaded(string key, IReadOnlyList<T> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var kept = key == _shown ? Selected.Select(id).ToHashSet() : [];
        _loading = null;
        _shown = key;
        Selected = [.. items.Where(item => kept.Contains(id(item)))];
    }

    public void LoadFailed()
    {
        _loading = null;
        Failed = true;
        Selected = [];
    }
}

/// <summary>The objects selected in a container's list.</summary>
internal sealed class ContainerSelection() : ListSelection<AdminObjectSummary>(item => item.Id);
