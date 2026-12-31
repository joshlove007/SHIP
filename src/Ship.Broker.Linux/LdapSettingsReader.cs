using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Ship.Ldap;

namespace Ship.Broker.Linux;

/// <summary>
/// Where the broker finds the directory and who it binds as: the <c>Ship:Ldap</c> configuration section (environment
/// variables such as <c>Ship__Ldap__Server</c>), or else <c>ldap.json</c> in the data folder. Neither ever holds the service
/// account's password, which only comes from the file <see cref="BindPasswordFile"/> names. Read strictly, as the portal reads
/// its direct LDAP settings: an unknown name (a password above all), a choice written as a number or anything that isn't a
/// host name or a DN is refused, never guessed at.
/// </summary>
internal static class LdapSettingsReader
{
    public const string SectionName = "Ship:Ldap";

    private static readonly HashSet<string> Keys = new(StringComparer.OrdinalIgnoreCase)
    {
        nameof(LdapConnectionSettings.Flavor), nameof(LdapConnectionSettings.Server), nameof(LdapConnectionSettings.Port),
        nameof(LdapConnectionSettings.Security), nameof(LdapConnectionSettings.BaseDn), nameof(LdapConnectionSettings.BindDn),
        nameof(LdapConnectionSettings.CaCertificateFile), nameof(LdapConnectionSettings.PasswordPolicyDn),
    };

    /// <summary>The settings in use, or why there are none: <see cref="LdapSettingsResult.Problem"/> is null when the broker simply isn't set up yet.</summary>
    public static LdapSettingsResult Read(BrokerFolder folder, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection(SectionName);
        if (section.GetChildren().Any())
        {
            return FromConfiguration(section);
        }

        string json;
        try
        {
            if (!File.Exists(folder.LdapSettingsPath))
            {
                return new LdapSettingsResult(null, null);
            }

            json = File.ReadAllText(folder.LdapSettingsPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new LdapSettingsResult(null, $"{folder.LdapSettingsPath} can't be read: {ex.GetType().Name}.");
        }

        return FromJson(json, Path.GetFileName(folder.LdapSettingsPath));
    }

    internal static LdapSettingsResult FromJson(string json, string fileName)
    {
        try
        {
            return JsonSerializer.Deserialize<LdapConnectionSettings>(json, LdapConnectionSettings.JsonOptions) is { } settings
                ? Checked(settings)
                : new LdapSettingsResult(null, $"{fileName} is empty.");
        }
        catch (JsonException ex)
        {
            return new LdapSettingsResult(null, $"{fileName} can't be read: {ex.Message}");
        }
    }

    internal static LdapSettingsResult FromConfiguration(IConfigurationSection section)
    {
        foreach (var child in section.GetChildren())
        {
            if (child.Key.Contains("password", StringComparison.OrdinalIgnoreCase) && !string.Equals(child.Key, nameof(LdapConnectionSettings.PasswordPolicyDn), StringComparison.OrdinalIgnoreCase))
            {
                return new LdapSettingsResult(null, $"{SectionName}:{child.Key} isn't read: the service account's password only comes from the file named by {BindPasswordFile.EnvironmentVariable}.");
            }

            if (!Keys.Contains(child.Key) || child.GetChildren().Any())
            {
                return new LdapSettingsResult(null, $"{SectionName}:{child.Key} isn't an LDAP setting.");
            }
        }

        var port = 0;
        if (section[nameof(LdapConnectionSettings.Port)] is { Length: > 0 } portText &&
            !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port))
        {
            return new LdapSettingsResult(null, $"{SectionName}:Port must be a number.");
        }

        if (!TryChoice(section, nameof(LdapConnectionSettings.Flavor), DirectoryFlavor.ActiveDirectory, out var flavor) ||
            !TryChoice(section, nameof(LdapConnectionSettings.Security), LdapSecurity.Ldaps, out var security))
        {
            return new LdapSettingsResult(null, $"{SectionName}:Flavor must be ActiveDirectory, Samba or OpenLdap, and Security must be Ldaps or StartTls.");
        }

        return Checked(new LdapConnectionSettings
        {
            Flavor = flavor,
            Server = section[nameof(LdapConnectionSettings.Server)]?.Trim() ?? string.Empty,
            Port = port,
            Security = security,
            BaseDn = section[nameof(LdapConnectionSettings.BaseDn)]?.Trim() ?? string.Empty,
            BindDn = section[nameof(LdapConnectionSettings.BindDn)]?.Trim() ?? string.Empty,
            CaCertificateFile = NullIfEmpty(section[nameof(LdapConnectionSettings.CaCertificateFile)]),
            PasswordPolicyDn = NullIfEmpty(section[nameof(LdapConnectionSettings.PasswordPolicyDn)]),
        });
    }

    private static LdapSettingsResult Checked(LdapConnectionSettings settings) =>
        settings.Problems() is [var problem, ..] ? new LdapSettingsResult(null, problem) : new LdapSettingsResult(settings, null);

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

/// <summary>What <see cref="LdapSettingsReader"/> found: the settings, or a problem in plain words, or neither when nothing is configured yet.</summary>
internal sealed record LdapSettingsResult(LdapConnectionSettings? Settings, string? Problem);
