using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Linux;

/// <summary>
/// The broker policy file, <c>policy.json</c> (the data folder's, unless <see cref="BrokerFolder.PolicyEnvironmentVariable"/>
/// names another), in the same format as on a domain controller. Settings writes it in one step (a new private file moved
/// over the old one), and a watcher notices when someone edits it by hand. A file that is there but can't be read makes every
/// feature that reads the policy refuse, never fall back to the defaults.
/// </summary>
internal sealed class BrokerPolicyFile(string path) : IPolicyFile, IDisposable
{
    // Editors often save in several steps; wait for them to finish before reading.
    private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(500);

    private readonly Lock _gate = new();
    private PhysicalFileProvider? _files;

    public static BrokerPolicyFile For(BrokerFolder folder) => new(folder.PolicyPath);

    public string Path { get; } = path;

    // Only a file that isn't there means "no policy"; one that can't be read throws, so every feature refuses.
    public string? Read() => PolicyFileText.ReadIfPresent(Path);

    public void Write(string text) => PrivateFiles.Replace(Path, text);

    public IChangeToken Watch()
    {
        PhysicalFileProvider files;
        lock (_gate)
        {
            var directory = System.IO.Path.GetDirectoryName(Path)!;
            if (!Directory.Exists(directory))
            {
                return NullChangeToken.Singleton;
            }

            files = _files ??= new PhysicalFileProvider(directory);
        }

        var settled = new CancellationTokenSource();
        files.Watch(System.IO.Path.GetFileName(Path)).RegisterChangeCallback(state => ((CancellationTokenSource)state!).CancelAfter(SettleDelay), settled);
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
