using System.Text;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Saved queries in one file. It's read the way policy.json is (only a file that isn't there counts as empty; anything else
/// that stops it being read is an error, so a save never writes over a file it couldn't read), and written through a staging
/// file of its own that then takes its place.
/// </summary>
/// <param name="secure">Runs on the file once it's in place (on a DC: the owner the data folder check expects).</param>
public sealed class SavedQueryFile(string path, Action<string>? secure = null) : ISavedQueryStore
{
    public string Path => path;

    public Task<string?> ReadAsync(CancellationToken cancellationToken) => Task.Run(() => PolicyFileText.ReadIfPresent(path), cancellationToken);

    public Task WriteAsync(string text, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(text);
        return Task.Run(() =>
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
            StagedFile.Write(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text), secure: secure);
        }, cancellationToken);
    }
}
