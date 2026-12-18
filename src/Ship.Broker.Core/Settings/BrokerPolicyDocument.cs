using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// The broker policy as the broker applies it right now: the last good content of <see cref="IPolicyFile"/>, and the
/// <see cref="Configuration"/> every feature binds its section from. <see cref="SettingsService"/> replaces it when an admin
/// saves a change or edits the file, and every <c>IOptionsMonitor</c> of a policy class picks that up at once.
/// </summary>
public sealed class BrokerPolicyDocument
{
    private readonly Lock _gate = new();
    private readonly PolicyConfigurationProvider _provider = new();
    private JsonObject _document = [];

    /// <summary>
    /// Reads the file. If it's there but can't be read at all, every feature refuses (rather than using defaults that may be
    /// more permissive than the file) until it's fixed, and <see cref="Problem"/> says why.
    /// </summary>
    public BrokerPolicyDocument(IPolicyFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        File = file;
        string? text = null;
        try
        {
            text = file.Read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Problem = $"{BrokerPolicy.FileName} couldn't be read: {ex.Message}";
        }

        string? problem = null;
        if (Problem is null && PolicyJson.TryParse(text, out var document, out problem) && PolicyJson.Flatten(document, out var data, out problem))
        {
            _document = document;
            Text = text;
            _provider.Replace(data);
        }
        else
        {
            // Not the defaults: they could be more permissive than what the admin wrote, so every feature refuses until the
            // file is fixed (a fixed file applies as soon as it's saved).
            Problem ??= problem;
            _provider.Replace(new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) { [BrokerPolicy.UnreadableKey] = Problem });
        }

        Configuration = new ConfigurationRoot([_provider]);
    }

    /// <summary>A document over configuration that's already loaded, such as a test's dictionary. Saved changes stay in memory.</summary>
    public static BrokerPolicyDocument FromConfiguration(IConfiguration configuration) =>
        new(new InMemoryPolicyFile(PolicyJson.Serialize(PolicyJson.FromConfiguration(configuration))));

    public IPolicyFile File { get; }

    /// <summary>The policy features read. Reloads (see <see cref="IConfiguration.GetReloadToken"/>) whenever the policy changes.</summary>
    public IConfiguration Configuration { get; }

    /// <summary>
    /// Why the file as it is now isn't what the broker applies (for example a hand edit that isn't valid JSON), or null when
    /// it is.
    /// </summary>
    public string? Problem
    {
        get
        {
            lock (_gate)
            {
                return field;
            }
        }

        internal set
        {
            lock (_gate)
            {
                field = value;
            }
        }
    }

    /// <summary>The file text that's applied, to tell a real change from the file watcher seeing the broker's own write.</summary>
    internal string? Text
    {
        get
        {
            lock (_gate)
            {
                return field;
            }
        }

        private set
        {
            lock (_gate)
            {
                field = value;
            }
        }
    }

    /// <summary>A copy of the applied document.</summary>
    internal JsonObject Snapshot()
    {
        lock (_gate)
        {
            return (JsonObject)_document.DeepClone();
        }
    }

    /// <summary>Whether no good version of the file has been read yet, so every feature refuses (see <see cref="BrokerPolicy.Unreadable"/>).</summary>
    internal bool IsUnreadable => Configuration[BrokerPolicy.UnreadableKey] is not null;

    /// <summary>Applies a document that has been checked: features see it on their next read.</summary>
    internal void Apply(JsonObject document, string? text)
    {
        if (!PolicyJson.Flatten(document, out var data, out var problem))
        {
            throw new InvalidOperationException(problem);
        }

        lock (_gate)
        {
            _document = (JsonObject)document.DeepClone();
            Text = text;
            Problem = null;
        }

        _provider.Replace(data);
    }
}
