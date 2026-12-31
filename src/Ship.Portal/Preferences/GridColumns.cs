using System.Security.Claims;
using System.Text;
using Ship.Broker.Core;
using Ship.Portal.Favorites;
using Ship.Portal.Hosting;

namespace Ship.Portal.Preferences;

/// <summary>A column of a list that can be left out. The name column never can.</summary>
public sealed record GridColumn(string Id, string Label);

/// <summary>The lists whose columns a person can choose, and the columns they may leave out.</summary>
public static class GridLists
{
    public const string Users = "users";
    public const string Groups = "groups";
    public const string Computers = "computers";
    public const string Browse = "browse";
    public const string Activity = "activity";

    public static IReadOnlyList<GridColumn> Of(string list) => list switch
    {
        Users => [new("username", "Username"), new("status", "Status"), new("location", "Location"), new("email", "Email")],
        Groups => [new("type", "Type"), new("description", "Description"), new("location", "Location")],
        Computers => [new("description", "Description"), new("location", "Location"), new("status", "Status")],
        Browse => [new("type", "Type"), new("description", "Description"), new("status", "Status")],
        Activity => [new("outcome", "Outcome"), new("event", "Event"), new("who", "Who")],
        _ => [],
    };
}

/// <summary>
/// Each person's column choice for the console's lists, kept with their profile in the portal's data folder under
/// <c>columns/</c>, so it follows them to another browser. Only the columns they left out are kept, so a new column shows.
/// </summary>
internal sealed partial class GridColumns(string dataPath, ILogger<GridColumns> logger)
{
    public const string FolderName = "columns";

    private const int MaxFileBytes = 1024;

    private readonly string _folder = Path.Combine(dataPath, FolderName);
    private readonly Lock _lock = new();

    /// <summary>The columns of <paramref name="list"/> this person left out.</summary>
    public IReadOnlySet<string> Hidden(ClaimsPrincipal user, string list) =>
        Read(user).Where(entry => entry.List == list).Select(entry => entry.Column).ToHashSet(StringComparer.Ordinal);

    /// <summary>Shows or leaves out a column. A column or list that doesn't exist is ignored.</summary>
    public void Set(ClaimsPrincipal user, string list, string column, bool shown)
    {
        if (AdminPins.KeyFor(user) is not { } key || GridLists.Of(list).All(known => known.Id != column))
        {
            return;
        }

        lock (_lock)
        {
            var entries = Read(user);
            entries.Remove((list, column));
            if (!shown)
            {
                entries.Add((list, column));
            }

            try
            {
                PrivateDirectory.Ensure(_folder);
                StagedFile.Write(Path.Combine(_folder, key), Encoding.ASCII.GetBytes(string.Join('\n', entries.Select(entry => $"{entry.List}:{entry.Column}"))));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogNotSaved(logger, ex.Message);
            }
        }
    }

    // Only lists and columns that exist are ever taken from the file.
    private HashSet<(string List, string Column)> Read(ClaimsPrincipal user)
    {
        if (AdminPins.KeyFor(user) is not { } key)
        {
            return [];
        }

        try
        {
            var file = new FileInfo(Path.Combine(_folder, key));
            return file.Exists && file.Length <= MaxFileBytes
                ? File.ReadAllLines(file.FullName)
                    .Select(line => line.Split(':'))
                    .Where(parts => parts.Length == 2 && GridLists.Of(parts[0]).Any(column => column.Id == parts[1]))
                    .Select(parts => (parts[0], parts[1]))
                    .ToHashSet()
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    [LoggerMessage(EventId = 9111, Level = LogLevel.Warning, Message = "A column choice couldn't be saved ({Reason}).")]
    private static partial void LogNotSaved(ILogger logger, string reason);
}
