using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// The objects selected in a container's list. A selection belongs to the view on screen (container, filter, Advanced and
/// page): loading another view empties it, and loading the same one again keeps what's still there, as the refreshed
/// objects (matched by objectGUID, since a renamed or disabled object is a different record). Nothing can be done with it
/// while a view loads or after one failed to.
/// </summary>
internal sealed class ContainerSelection
{
    private string? _shown;
    private string? _loading;

    public HashSet<AdminObjectSummary> Selected { get; set; } = [];

    public bool Failed { get; private set; }

    /// <summary>The selection is of the view on screen, loaded and current, so it can be moved.</summary>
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
    public void Loaded(string key, IReadOnlyList<AdminObjectSummary> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var kept = key == _shown ? Selected.Select(item => item.Id).ToHashSet() : [];
        _loading = null;
        _shown = key;
        Selected = [.. items.Where(item => kept.Contains(item.Id))];
    }

    public void LoadFailed()
    {
        _loading = null;
        Failed = true;
        Selected = [];
    }
}
