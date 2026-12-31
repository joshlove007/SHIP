using System.Text.Json;
using Ship.Channel;

namespace Ship.Portal.Settings;

/// <summary>Who SHIP is set up for. It changes what the console puts up front; it never changes who may do what.</summary>
public enum ShipMode
{
    /// <summary>The way SHIP has always worked: the full directory admin console. What every existing install keeps.</summary>
    CompanyAd,

    /// <summary>A home or homelab: people, groups, apps and 2FA up front, the enterprise tools under Advanced.</summary>
    Home,
}

/// <summary>Where a Home install's users and groups live.</summary>
public enum DirectorySource
{
    /// <summary>An Active Directory (or other directory) that is already there.</summary>
    Existing,

    /// <summary>The directory container SHIP's own project ships (Samba AD).</summary>
    BuiltIn,
}

/// <summary>
/// The mode choice, kept in <c>mode.json</c> in the portal's config folder.
/// </summary>
/// <param name="Source">Only meaningful in Home mode.</param>
/// <param name="FullDomainController">
/// Home mode with the built-in directory: whether the directory also runs as a full domain controller (DNS, Kerberos and SMB,
/// so Windows PCs can join, on an IP address of its own). Off by default: the directory then only answers LDAP and LDAPS.
/// </param>
public sealed record ModeChoice(ShipMode Mode = ShipMode.CompanyAd, DirectorySource Source = DirectorySource.Existing, bool FullDomainController = false)
{
    public bool IsHome => Mode == ShipMode.Home;

    /// <summary>The combination that makes sense: the other two settings only count in Home mode with the built-in directory.</summary>
    public ModeChoice Normalized() => this with
    {
        Source = Mode == ShipMode.Home ? Source : DirectorySource.Existing,
        FullDomainController = Mode == ShipMode.Home && Source == DirectorySource.BuiltIn && FullDomainController,
    };
}

/// <summary>
/// Keeps the <see cref="ModeChoice"/>. A missing, unreadable or hand-edited file means Company AD, which is how SHIP has
/// always looked, so an existing install never changes by itself. Only admins change it (Settings asks the broker first), or
/// whoever holds the setup code while setup is still open.
/// </summary>
public sealed partial class ShipModeStore
{
    public const string FileName = "mode.json";

    private readonly string _path;
    private readonly Lock _gate = new();
    private ModeChoice _current = new();

    public ShipModeStore(string dataPath)
    {
        _path = Path.Combine(dataPath, FileName);
        _current = Read();
    }

    // Unreadable or missing: Company AD until an admin chooses again.
    private ModeChoice Read()
    {
        try
        {
            if (File.Exists(_path) && JsonSerializer.Deserialize<ModeChoice>(File.ReadAllBytes(_path), ChannelProtocol.JsonOptions) is { } stored &&
                Enum.IsDefined(stored.Mode) && Enum.IsDefined(stored.Source))
            {
                return stored.Normalized();
            }
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
        }

        return new ModeChoice();
    }

    public event Action? Changed;

    public ModeChoice Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    public bool IsHome => Current.IsHome;

    /// <summary>Saves the choice.</summary>
    /// <returns>The choice just before and just after, read in the same step (for the audit line).</returns>
    public (ModeChoice Before, ModeChoice After) Save(ModeChoice choice)
    {
        ArgumentNullException.ThrowIfNull(choice);
        if (!Enum.IsDefined(choice.Mode) || !Enum.IsDefined(choice.Source))
        {
            throw new ArgumentException("That isn't a mode SHIP knows.", nameof(choice));
        }

        var updated = choice.Normalized();
        ModeChoice previous;
        lock (_gate)
        {
            previous = _current;
            if (previous == updated)
            {
                return (previous, updated);
            }

            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(updated, ChannelProtocol.JsonOptions));
            File.Move(temp, _path, overwrite: true);
            _current = updated;
        }

        Changed?.Invoke();
        return (previous, updated);
    }

    /// <summary>
    /// Saves the choice only if <c>mode.json</c> still says what <paramref name="expected"/> says, so a page that was opened before
    /// someone else's change can't undo it.
    /// </summary>
    /// <returns>The choice just before and just after, or null when it changed meanwhile and nothing was saved.</returns>
    public (ModeChoice Before, ModeChoice After)? SaveIfUnchanged(ModeChoice expected, ModeChoice choice)
    {
        ArgumentNullException.ThrowIfNull(expected);
        lock (_gate)
        {
            var stored = Read();
            if (stored == expected.Normalized())
            {
                _current = stored;
                return Save(choice);
            }

            _current = stored;
        }

        Changed?.Invoke();
        return null;
    }

    /// <summary>
    /// Saves the choice made on the setup page, which the setup code (or the home network) vouches for rather than a signed-in
    /// admin: only the page itself calls this, while setup is open and unlocked. Settings uses <see cref="Save"/> after its checks.
    /// </summary>
    public (ModeChoice Before, ModeChoice After) SaveFromSetup(ModeChoice choice) => Save(choice);

    /// <summary>What a mode is called, for settings and audit lines.</summary>
    public static string Label(ShipMode mode) => mode == ShipMode.Home ? "Home and homelab" : "Company AD";

    /// <summary>The audit line for a change.</summary>
    public static string Describe(ModeChoice choice) =>
        !choice.IsHome ? Label(ShipMode.CompanyAd)
        : choice.Source == DirectorySource.BuiltIn ? $"{Label(ShipMode.Home)}, built-in directory{(choice.FullDomainController ? " as a full domain controller" : " for apps")}"
        : $"{Label(ShipMode.Home)}, existing directory";

    /// <summary>Settings' General page and setup: who chose the mode, and what it is now.</summary>
    [LoggerMessage(EventId = 8050, Level = LogLevel.Information, Message = "{Admin} changed SHIP's mode: {Before} to {After}.")]
    public static partial void LogModeChanged(ILogger logger, string admin, string before, string after);
}
