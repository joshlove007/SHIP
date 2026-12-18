using System.Text;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
using Ship.Ldap;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// The policy in direct LDAP mode: <c>policy.json</c> in the portal's config folder, in the same format as the broker's on a
/// DC. Settings writes it in one step (a new file, readable only by the app, moved over the old one), and a watcher notices
/// hand edits.
/// </summary>
internal sealed class PortalPolicyFile(string path) : IPolicyFile, IDisposable
{
    // Editors often save in several steps; wait for them to finish before reading.
    private static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(500);

    private readonly Lock _gate = new();
    private PhysicalFileProvider? _files;

    public static PortalPolicyFile In(string dataPath) => new(System.IO.Path.Combine(dataPath, BrokerPolicy.FileName));

    public string Path { get; } = path;

    // Only a file that isn't there means "no policy"; one that can't be read throws, so every feature refuses (as on a DC).
    public string? Read() => PolicyFileText.ReadIfPresent(Path);

    public void Write(string text) => PrivateFile.Replace(Path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text));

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
