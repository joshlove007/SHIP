using System.Diagnostics;
using System.Xml;
using System.Xml.Linq;

namespace Ship.Broker.Core.PwmImport;

/// <summary>
/// A <c>PwmConfiguration.xml</c>, read as untrusted input: no DTDs or external entities, size and count limits, and values
/// kept only for the kinds of settings SHIP can import (everything else is known only by its key).
/// </summary>
public sealed class PwmConfiguration
{
    public const int MaxBytes = 2 * 1024 * 1024;
    private const int MaxSettings = 5000;
    private const int MaxValuesPerSetting = 500;
    // Long enough for custom CSS with a small logo built in; JSON values have their own, smaller limit.
    private const int MaxValueLength = 512 * 1024;
    private const int MaxNameLength = 200;

    // PWM nests four deep (PwmConfiguration, settings, setting, value). Anything much deeper isn't PWM's, and unbounded nesting
    // makes building the document slow and reading its text recurse until the process dies.
    internal const int MaxDepth = 32;

    // Reading even the largest file allowed takes well under a second; more means something is wrong with it.
    internal static readonly TimeSpan MaxReadTime = TimeSpan.FromSeconds(10);

    // The kinds of settings whose values SHIP reads. Anything else (secrets, keys, certificates, files, actions and web
    // services, which can hold credentials) keeps no value at all.
    private static readonly HashSet<string> ReadableSyntaxes = new(StringComparer.Ordinal)
    {
        "STRING", "STRING_ARRAY", "TEXT_AREA", "LOCALIZED_STRING", "LOCALIZED_TEXT_AREA", "NUMERIC", "DURATION", "BOOLEAN", "SELECT",
        "FORM", "CHALLENGE", "PROFILE", "VERIFICATION_METHOD", "USER_PERMISSION", "OPTIONLIST",
    };

    private PwmConfiguration(string? version, IReadOnlyList<PwmSetting> settings, IReadOnlyList<PwmLocaleBundle> bundles)
    {
        Version = version;
        Settings = settings;
        Bundles = bundles;
    }

    /// <summary>The PWM version that wrote the file (<c>pwmVersion</c>), when it's a plain version number.</summary>
    public string? Version { get; }

    /// <summary>Every setting in the file, in file order. Settings PWM marked as back at their default are left out.</summary>
    public IReadOnlyList<PwmSetting> Settings { get; }

    public IReadOnlyList<PwmLocaleBundle> Bundles { get; }

    /// <summary>Reads a configuration file.</summary>
    /// <exception cref="PwmConfigurationException">It isn't a PWM configuration SHIP can read; the message says why, for the admin.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static PwmConfiguration Read(byte[] file, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.Length == 0)
        {
            throw new PwmConfigurationException("The file is empty.");
        }

        if (file.Length > MaxBytes)
        {
            throw new PwmConfigurationException($"The file is larger than {MaxBytes / (1024 * 1024)} MB, so it isn't a PWM configuration SHIP can read.");
        }

        XDocument document;
        var settings = new XmlReaderSettings
        {
            // A DTD can define entities that expand without end or read local files; PWM never writes one.
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 4L * MaxBytes,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            // One forward-only pass first, which needs no memory per level: the document is only built once its nesting is
            // known to be shallow, and reading stops when cancelled or when it takes too long.
            CheckShape(file, settings, cancellationToken);
            using var stream = new MemoryStream(file, writable: false);
            using var reader = XmlReader.Create(stream, settings);
            document = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException ex)
        {
            throw new PwmConfigurationException(ex.Message.Contains("DTD", StringComparison.OrdinalIgnoreCase)
                ? "The file contains a DTD, which PWM never writes, so SHIP won't read it."
                : "The file isn't valid XML, so it isn't a PWM configuration.");
        }

        if (document.Root is not { Name.LocalName: "PwmConfiguration", Name.NamespaceName.Length: 0 } root)
        {
            throw new PwmConfigurationException("This isn't a PWM configuration file. Choose PwmConfiguration.xml from PWM's application folder.");
        }

        var version = Attribute(root, "pwmVersion") is { Length: <= 40 } text && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
            ? text
            : null;

        var elements = root.Elements("settings").Elements("setting").ToList();
        if (elements.Count > MaxSettings)
        {
            throw new PwmConfigurationException($"The file has more than {MaxSettings} settings, so it isn't a PWM configuration SHIP can read.");
        }

        var read = new List<PwmSetting>();
        foreach (var element in elements)
        {
            var key = Attribute(element, "key");
            if (!IsName(key))
            {
                continue;
            }

            // A <default/> marker means the admin reset it: PWM uses its default, whatever values are next to it.
            if (element.Element("default") is not null)
            {
                continue;
            }

            var profile = Attribute(element, "profile") is { Length: > 0 } named ? named : null;
            if (profile is not null && (profile.Length > MaxNameLength || profile.Any(char.IsControl)))
            {
                continue;
            }

            var syntax = Attribute(element, "syntax");
            var values = syntax is not null && ReadableSyntaxes.Contains(syntax) ? Values(element, key!) : [];
            read.Add(new PwmSetting(key!, profile, syntax is { Length: <= 40 } ? syntax : null, values));
        }

        var bundles = new List<PwmLocaleBundle>();
        foreach (var element in root.Elements("localeBundle").Take(MaxSettings))
        {
            if (Attribute(element, "bundle") is { } bundle && IsName(bundle) && Attribute(element, "key") is { } key && IsName(key))
            {
                bundles.Add(new PwmLocaleBundle(bundle, key, Values(element, key)));
            }
        }

        return new PwmConfiguration(version, read, bundles);
    }

    private static List<PwmValue> Values(XElement element, string key)
    {
        var values = element.Elements("value").ToList();
        if (values.Count > MaxValuesPerSetting)
        {
            throw new PwmConfigurationException($"The setting {key} has more than {MaxValuesPerSetting} values, so the file isn't one SHIP can read.");
        }

        var result = new List<PwmValue>();
        foreach (var value in values)
        {
            // Only text directly in <value>: PWM never nests elements there, and a value that does isn't read at all.
            if (value.Elements().Any())
            {
                continue;
            }

            var text = string.Concat(value.Nodes().OfType<XText>().Select(node => node.Value));
            var locale = Attribute(value, "locale") ?? string.Empty;
            if (text.Length <= MaxValueLength && locale.Length <= 20 && !locale.Any(char.IsControl))
            {
                result.Add(new PwmValue(text, locale));
            }
        }

        return result;
    }

    /// <summary>Refuses a file nested deeper than <see cref="MaxDepth"/>, or that takes longer than <see cref="MaxReadTime"/> to read.</summary>
    private static void CheckShape(byte[] file, XmlReaderSettings settings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = Stopwatch.GetTimestamp();
        using var stream = new MemoryStream(file, writable: false);
        using var reader = XmlReader.Create(stream, settings);
        var nodes = 0;
        while (reader.Read())
        {
            if (reader.Depth > MaxDepth)
            {
                throw new PwmConfigurationException($"The file nests elements more than {MaxDepth} deep, which PWM never does, so SHIP won't read it.");
            }

            if (++nodes % 1024 == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (Stopwatch.GetElapsedTime(started) > MaxReadTime)
                {
                    throw new PwmConfigurationException("Reading the file took too long, so it isn't a PWM configuration SHIP can read.");
                }
            }
        }
    }

    private static string? Attribute(XElement element, string name) => element.Attribute(name)?.Value;

    private static bool IsName(string? name) =>
        name is { Length: > 0 and <= MaxNameLength } && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
}
