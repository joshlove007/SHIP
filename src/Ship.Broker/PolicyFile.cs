using System.Text;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;

namespace Ship.Broker;

/// <summary>
/// The broker policy file, <c>policy.json</c>, in the locked-down settings folder next to broker.json. Settings writes it
/// in one step (a new file moved over the old one, so it inherits the folder's SYSTEM and Administrators only permissions),
/// and a watcher notices when someone edits it by hand.
/// </summary>
internal sealed class PolicyFile(string path) : IPolicyFile, IDisposable
{
    // Editors often save in several steps; wait for them to finish before reading.
    private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(500);

    private readonly Lock _gate = new();
    private PhysicalFileProvider? _files;

    public PolicyFile()
        : this(DefaultPath)
    {
    }

    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, BrokerPolicy.FileName);

    /// <summary>
    /// Reads the file. It's optional: without it every feature keeps its defaults, and the optional ones stay off. A file
    /// that is there but can't be read is reported as the error, and every feature that reads the policy refuses until
    /// it's fixed (rather than falling back to the defaults, which could be more permissive than what the admin wrote).
    /// </summary>
    public static (IConfiguration Policy, string? Error) Load()
    {
        try
        {
            // Only a file that isn't there means "no policy"; access denied and the like are errors, not an empty policy.
            return PolicyFileText.ReadIfPresent(DefaultPath) is { } text
                ? (BrokerPolicy.Parse(text), null)
                : (new ConfigurationBuilder().Build(), null);
        }
        catch (Exception exception) when (exception is FormatException or IOException or UnauthorizedAccessException)
        {
            // Not the defaults: a broken (or locked, or unreadable) file must not quietly bring back settings the admin
            // had tightened, and it must not stop the service either: sign-in and password changes don't need the policy.
            return (BrokerPolicy.Unreadable(exception.Message), exception.Message);
        }
    }

    public string? Read() => PolicyFileText.ReadIfPresent(path);

    public void Write(string text)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(temp, path, overwrite: true);
        BrokerDataDirectory.Protect(path);
    }

    public IChangeToken Watch()
    {
        PhysicalFileProvider files;
        lock (_gate)
        {
            var directory = Path.GetDirectoryName(path)!;
            if (_files is null)
            {
                // Before the broker is paired the folder may not exist yet; Settings still reads the file on every visit.
                if (!Directory.Exists(directory))
                {
                    return NullChangeToken.Singleton;
                }

                _files = new PhysicalFileProvider(directory);
            }

            files = _files;
        }

        var settled = new CancellationTokenSource();
        files.Watch(Path.GetFileName(path)).RegisterChangeCallback(state => ((CancellationTokenSource)state!).CancelAfter(SettleDelay), settled);
        return new CancellationChangeToken(settled.Token);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _files?.Dispose();
        }
    }
}
