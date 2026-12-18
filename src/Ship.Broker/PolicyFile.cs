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
    /// Reads the file as configuration, for the command line (the service uses <see cref="IPolicyFile"/>). A file that isn't
    /// valid JSON leaves the defaults in place and is reported as the error.
    /// </summary>
    public static (IConfiguration Policy, string? Error) Load()
    {
        try
        {
            return (new ConfigurationBuilder().AddJsonFile(DefaultPath, optional: true, reloadOnChange: false).Build(), null);
        }
        catch (InvalidDataException exception)
        {
            return (new ConfigurationBuilder().Build(), exception.InnerException?.Message ?? exception.Message);
        }
    }

    public string? Read() => File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null;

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
