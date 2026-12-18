using System.Text.Json;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// Whether this portal uses direct LDAP, and with which settings: from the <c>Ship:Ldap</c> configuration section
/// (environment variables such as <c>Ship__Ldap__Server</c>), or else from <c>ldap.json</c> in the config folder, which the
/// setup page writes. Neither ever holds the service account's password (see <see cref="BindPasswordFile"/>).
/// </summary>
internal sealed class LdapModeStore
{
    public const string FileName = "ldap.json";
    public const string SectionName = "Ship:Ldap";

    private static readonly HashSet<string> Keys = new(StringComparer.OrdinalIgnoreCase)
    {
        nameof(LdapConnectionSettings.Flavor), nameof(LdapConnectionSettings.Server), nameof(LdapConnectionSettings.Port),
        nameof(LdapConnectionSettings.Security), nameof(LdapConnectionSettings.BaseDn), nameof(LdapConnectionSettings.BindDn),
        nameof(LdapConnectionSettings.CaCertificateFile), nameof(LdapConnectionSettings.PasswordPolicyDn),
    };

    private readonly string _path;
    private readonly Lock _gate = new();
    private LdapConnectionSettings? _current;

    public LdapModeStore(string dataPath, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _path = Path.Combine(dataPath, FileName);
        var section = configuration.GetSection(SectionName);
        if (section.GetChildren().Any())
        {
            FromEnvironment = true;
            (_current, Problem) = FromConfiguration(section);
        }
        else if (File.Exists(_path))
        {
            (_current, Problem) = FromJson(File.ReadAllText(_path));
        }
    }

    /// <summary>The settings in use, or null when this portal uses a broker (or the settings can't be used, see <see cref="Problem"/>).</summary>
    public LdapConnectionSettings? Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>The settings come from the environment, so the setup page and Settings can't change them.</summary>
    public bool FromEnvironment { get; }

    /// <summary>Why the configured settings can't be used, or null.</summary>
    public string? Problem { get; }

    /// <summary>Whether direct LDAP is configured at all, usable or not. Setup stays closed while it is.</summary>
    public bool IsConfigured => Current is not null || Problem is not null;

    /// <summary>Saves settings from the setup page, replacing ldap.json in one step.</summary>
    public void Save(LdapConnectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (FromEnvironment)
        {
            throw new InvalidOperationException("Direct LDAP is configured by the environment.");
        }

        if (settings.Problems() is [var problem, ..])
        {
            throw new ArgumentException(problem, nameof(settings));
        }

        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            PrivateFile.Replace(_path, JsonSerializer.SerializeToUtf8Bytes(settings, LdapConnectionSettings.JsonOptions));
            _current = settings;
        }
    }

    /// <summary>Stops using direct LDAP (an admin did, in Settings), which opens setup again.</summary>
    public void Forget()
    {
        if (FromEnvironment)
        {
            throw new InvalidOperationException("Direct LDAP is configured by the environment.");
        }

        lock (_gate)
        {
            File.Delete(_path);
            _current = null;
        }
    }

    /// <summary>
    /// Reads the settings strictly: unknown keys (a password above all), choices given as numbers and anything
    /// <see cref="LdapConnectionSettings.Problems"/> finds are refused, never guessed at.
    /// </summary>
    internal static (LdapConnectionSettings? Settings, string? Problem) FromConfiguration(IConfigurationSection section)
    {
        foreach (var child in section.GetChildren())
        {
            if (child.Key.Contains("password", StringComparison.OrdinalIgnoreCase) && !string.Equals(child.Key, nameof(LdapConnectionSettings.PasswordPolicyDn), StringComparison.OrdinalIgnoreCase))
            {
                return (null, $"{SectionName}:{child.Key} isn't read: the service account's password only comes from the file named by {BindPasswordFile.EnvironmentVariable}.");
            }

            if (!Keys.Contains(child.Key) || child.GetChildren().Any())
            {
                return (null, $"{SectionName}:{child.Key} isn't a direct LDAP setting.");
            }
        }

        var port = 0;
        if (section[nameof(LdapConnectionSettings.Port)] is { Length: > 0 } portText &&
            !int.TryParse(portText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port))
        {
            return (null, $"{SectionName}:Port must be a number.");
        }

        if (!TryChoice(section, nameof(LdapConnectionSettings.Flavor), DirectoryFlavor.ActiveDirectory, out var flavor) ||
            !TryChoice(section, nameof(LdapConnectionSettings.Security), LdapSecurity.Ldaps, out var security))
        {
            return (null, $"{SectionName}:Flavor must be ActiveDirectory, Samba or OpenLdap, and Security must be Ldaps or StartTls.");
        }

        var settings = new LdapConnectionSettings
        {
            Flavor = flavor,
            Server = section[nameof(LdapConnectionSettings.Server)]?.Trim() ?? string.Empty,
            Port = port,
            Security = security,
            BaseDn = section[nameof(LdapConnectionSettings.BaseDn)]?.Trim() ?? string.Empty,
            BindDn = section[nameof(LdapConnectionSettings.BindDn)]?.Trim() ?? string.Empty,
            CaCertificateFile = NullIfEmpty(section[nameof(LdapConnectionSettings.CaCertificateFile)]),
            PasswordPolicyDn = NullIfEmpty(section[nameof(LdapConnectionSettings.PasswordPolicyDn)]),
        };
        return Checked(settings);
    }

    internal static (LdapConnectionSettings? Settings, string? Problem) FromJson(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<LdapConnectionSettings>(json, LdapConnectionSettings.JsonOptions) is { } settings
                ? Checked(settings)
                : (null, $"{FileName} is empty.");
        }
        catch (JsonException ex)
        {
            return (null, $"{FileName} can't be read: {ex.Message}");
        }
    }

    private static (LdapConnectionSettings?, string?) Checked(LdapConnectionSettings settings) =>
        settings.Problems() is [var problem, ..] ? (null, problem) : (settings, null);

    private static bool TryChoice<T>(IConfigurationSection section, string key, T fallback, out T value)
        where T : struct, Enum
    {
        value = fallback;
        var text = section[key]?.Trim();
        return string.IsNullOrEmpty(text) ||
               (!char.IsAsciiDigit(text[0]) && text[0] != '-' && Enum.TryParse(text, ignoreCase: true, out value) && Enum.IsDefined(value));
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
