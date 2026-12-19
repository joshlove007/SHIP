using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MudBlazor;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Hosting;

namespace Ship.Portal.Favorites;

/// <summary>What a pin points at. Each kind has one fixed address shape (<see cref="AdminPin.Href"/>).</summary>
public enum PinKind
{
    User,
    Group,
    Computer,

    /// <summary>An OU, container or the domain.</summary>
    Container,

    /// <summary>Any other directory object (a contact, a service account).</summary>
    OtherObject,

    /// <summary>A built-in query, by its id.</summary>
    Query,

    /// <summary>A saved query, by its GUID.</summary>
    SavedQuery,
}

/// <summary>
/// An object or query an admin pinned: where it is (a kind and a GUID or query id, never a stored address, so a pin can only
/// ever lead to a console page) and the name it had when pinned. The page it opens checks the admin's rights as always.
/// </summary>
public sealed partial record AdminPin(PinKind Kind, string Target, string Label, string? Detail = null)
{
    public string Href => Kind switch
    {
        PinKind.User => $"/admin/users/{Target}",
        PinKind.Query => $"/admin/queries/run/{Target}",
        PinKind.SavedQuery => $"/admin/queries/saved/{Target}",
        _ => $"/admin/objects/{Target}",
    };

    public string Icon => Kind switch
    {
        PinKind.User => Icons.Material.Outlined.Person,
        PinKind.Group => Icons.Material.Outlined.Groups,
        PinKind.Computer => Icons.Material.Outlined.Computer,
        PinKind.Container => Icons.Material.Outlined.Folder,
        PinKind.Query or PinKind.SavedQuery => Icons.Material.Outlined.ManageSearch,
        _ => Icons.Material.Outlined.Description,
    };

    /// <summary>The kind for a directory object of <paramref name="kind"/>.</summary>
    public static PinKind KindOf(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => PinKind.User,
        AdminObjectKind.Group => PinKind.Group,
        AdminObjectKind.Computer => PinKind.Computer,
        AdminObjectKind.Domain or AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container => PinKind.Container,
        _ => PinKind.OtherObject,
    };

    /// <summary>
    /// The pin with its target in canonical form and its texts trimmed and shortened, or null when it isn't a pin SHIP
    /// would make (unknown kind, a target of the wrong shape, no name).
    /// </summary>
    public static AdminPin? Normalize(AdminPin? pin)
    {
        if (pin is null || !Enum.IsDefined(pin.Kind) || Clean(pin.Label, AdminPins.MaxLabelLength) is not { } label)
        {
            return null;
        }

        string target;
        if (pin.Kind == PinKind.Query)
        {
            if (pin.Target is not { } id || !QueryId().IsMatch(id))
            {
                return null;
            }

            target = id;
        }
        else if (Guid.TryParseExact(pin.Target, "D", out var guid) && guid != Guid.Empty)
        {
            target = guid.ToString("D");
        }
        else
        {
            return null;
        }

        return new AdminPin(pin.Kind, target, label, Clean(pin.Detail, AdminPins.MaxDetailLength));
    }

    private static string? Clean(string? text, int max)
    {
        if (text is null)
        {
            return null;
        }

        var cleaned = new string(text.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (cleaned.Length > max)
        {
            cleaned = cleaned[..max].TrimEnd();
        }

        return cleaned.Length == 0 ? null : cleaned;
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex QueryId();
}

/// <summary>What happened when an admin pinned something.</summary>
public enum PinOutcome
{
    Pinned,
    AlreadyPinned,
    Full,
    Invalid,
    NotSaved,
}

/// <summary>
/// Each admin's pins (C35), kept in the portal's data folder under <c>pins/</c>, one small file per admin named by a hash of
/// their SID (the SID itself isn't in the name). At most <see cref="MaxPins"/> each, with short names; a file that's too
/// big or can't be read counts as no pins. They're only ever shown inside the admin console and the palette for admins.
/// </summary>
internal sealed partial class AdminPins
{
    public const int MaxPins = 30;
    public const int MaxLabelLength = 120;
    public const int MaxDetailLength = 200;
    public const int MaxFileBytes = 64 * 1024;
    public const string FolderName = "pins";

    // The pins of this many admins are kept in memory at most; the rest are read from their files when needed.
    private const int MaxCached = 256;

    private readonly string _folder;
    private readonly ILogger<AdminPins> _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, IReadOnlyList<AdminPin>> _cache = new(StringComparer.Ordinal);

    public AdminPins(string dataPath, ILogger<AdminPins> logger)
    {
        _folder = Path.Combine(dataPath, FolderName);
        _logger = logger;
    }

    /// <summary>Raised with an admin's key (<see cref="KeyFor(ClaimsPrincipal)"/>) when their pins change.</summary>
    public event Action<string>? Changed;

    /// <summary>The key an admin's pins are kept under, or null for a missing or malformed SID.</summary>
    public static string? KeyFor(string? sid)
    {
        if (sid is null || !SidShape().IsMatch(sid))
        {
            return null;
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("ship-pins\n" + sid.ToUpperInvariant())));
    }

    public static string? KeyFor(ClaimsPrincipal user) => KeyFor(user.FindFirstValue(ClaimTypes.PrimarySid));

    public IReadOnlyList<AdminPin> List(string key)
    {
        lock (_gate)
        {
            return Read(key);
        }
    }

    public bool IsPinned(string key, PinKind kind, string target) =>
        List(key).Any(pin => pin.Kind == kind && string.Equals(pin.Target, target, StringComparison.OrdinalIgnoreCase));

    public PinOutcome Pin(string key, AdminPin pin)
    {
        if (AdminPin.Normalize(pin) is not { } normalized)
        {
            return PinOutcome.Invalid;
        }

        lock (_gate)
        {
            var pins = Read(key);
            if (pins.Any(existing => Same(existing, normalized)))
            {
                return PinOutcome.AlreadyPinned;
            }

            if (pins.Count >= MaxPins)
            {
                return PinOutcome.Full;
            }

            if (!Save(key, [.. pins, normalized]))
            {
                return PinOutcome.NotSaved;
            }
        }

        Changed?.Invoke(key);
        return PinOutcome.Pinned;
    }

    /// <returns>False when it wasn't pinned or the change couldn't be saved.</returns>
    public bool Unpin(string key, PinKind kind, string target)
    {
        lock (_gate)
        {
            var pins = Read(key);
            var kept = pins.Where(pin => !(pin.Kind == kind && string.Equals(pin.Target, target, StringComparison.OrdinalIgnoreCase))).ToList();
            if (kept.Count == pins.Count || !Save(key, kept))
            {
                return false;
            }
        }

        Changed?.Invoke(key);
        return true;
    }

    /// <summary>Keeps a pin's name up to date when its object is shown under another name (renamed since).</summary>
    public void Refresh(string key, AdminPin pin)
    {
        if (AdminPin.Normalize(pin) is not { } normalized)
        {
            return;
        }

        lock (_gate)
        {
            var pins = Read(key);
            var index = pins.ToList().FindIndex(existing => Same(existing, normalized));
            if (index < 0 || pins[index] == normalized || !Save(key, [.. pins.Select((existing, i) => i == index ? normalized : existing)]))
            {
                return;
            }
        }

        Changed?.Invoke(key);
    }

    private static bool Same(AdminPin a, AdminPin b) => a.Kind == b.Kind && string.Equals(a.Target, b.Target, StringComparison.OrdinalIgnoreCase);

    private string PathOf(string key) => Path.Combine(_folder, $"{key}.json");

    private IReadOnlyList<AdminPin> Read(string key)
    {
        if (_cache.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var pins = Load(PathOf(key));
        Remember(key, pins);
        return pins;
    }

    private void Remember(string key, IReadOnlyList<AdminPin> pins)
    {
        if (_cache.Count >= MaxCached && !_cache.ContainsKey(key))
        {
            _cache.Clear();
        }

        _cache[key] = pins;
    }

    // Only pins SHIP would make are kept, once each, and no more than the limit: a hand-edited or damaged file can't add
    // anything else to the menu.
    private List<AdminPin> Load(string path)
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists)
            {
                return [];
            }

            if (file.Length > MaxFileBytes)
            {
                LogUnreadable(_logger, path, "it's larger than the limit");
                return [];
            }

            var stored = JsonSerializer.Deserialize<List<AdminPin?>>(File.ReadAllBytes(path), ChannelProtocol.JsonOptions) ?? [];
            var pins = new List<AdminPin>();
            foreach (var pin in stored.Select(AdminPin.Normalize).OfType<AdminPin>())
            {
                if (pins.Count < MaxPins && !pins.Any(existing => Same(existing, pin)))
                {
                    pins.Add(pin);
                }
            }

            return pins;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            LogUnreadable(_logger, path, ex.Message);
            return [];
        }
    }

    private bool Save(string key, IReadOnlyList<AdminPin> pins)
    {
        var path = PathOf(key);
        try
        {
            PrivateDirectory.Ensure(_folder);
            StagedFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(pins, ChannelProtocol.JsonOptions));
            Remember(key, pins);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogNotSaved(_logger, path, ex.Message);
            return false;
        }
    }

    [GeneratedRegex("^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SidShape();

    [LoggerMessage(EventId = 9100, Level = LogLevel.Warning, Message = "The pins in {Path} can't be read ({Reason}), so that admin's menu shows none.")]
    private static partial void LogUnreadable(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 9101, Level = LogLevel.Warning, Message = "The pins in {Path} couldn't be saved ({Reason}); the change wasn't made.")]
    private static partial void LogNotSaved(ILogger logger, string path, string reason);
}
