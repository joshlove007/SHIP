using System.Security.Cryptography;
using Ship.Broker.Core;
using Ship.Core.AppTiles;

namespace Ship.Portal.AppTiles;

/// <summary>
/// App tile icons in the portal's data folder (<c>app-icons</c>), named by the SHA-256 of their content, so the same image
/// is kept once and a name can never point at different content. Only checked images go in (<see cref="AppIconImage"/>),
/// each at most <see cref="AppIconImage.MaxBytes"/>, and at most <see cref="MaxIcons"/> of them.
/// </summary>
internal sealed class AppIconStore
{
    public const int MaxIcons = 500;

    private readonly string _folder;
    private readonly Lock _gate = new();

    public AppIconStore(string dataPath) => _folder = Path.Combine(dataPath, "app-icons");

    /// <summary>Stores the image; returns its name (as tiles write it), or why it can't be used.</summary>
    public (string? Id, string? Problem) Save(byte[] data)
    {
        var (content, extension, problem) = AppIconImage.Check(data);
        if (content is null || extension is null)
        {
            return (null, problem);
        }

        var id = $"{Convert.ToHexStringLower(SHA256.HashData(content))}.{extension}";
        var path = Path.Combine(_folder, id);
        lock (_gate)
        {
            if (File.Exists(path))
            {
                return (id, null);
            }

            Directory.CreateDirectory(_folder);
            if (Directory.EnumerateFiles(_folder).Count(file => AppTileIcons.IsStoredName(Path.GetFileName(file))) >= MaxIcons)
            {
                return (null, $"SHIP already keeps {MaxIcons} app icons. Use a built-in icon instead.");
            }

            StagedFile.Write(path, content);
        }

        return (id, null);
    }

    /// <summary>Whether there's a stored icon by that name (policy.json can name one the data folder no longer has).</summary>
    public bool Exists(string? id) => AppTileIcons.IsStoredName(id) && File.Exists(Path.Combine(_folder, id!));

    /// <summary>A stored icon and its content type, or null when there's none by that name.</summary>
    public (byte[] Bytes, string ContentType)? Read(string id)
    {
        if (!AppTileIcons.IsStoredName(id))
        {
            return null;
        }

        try
        {
            return (File.ReadAllBytes(Path.Combine(_folder, id)), AppIconImage.ContentType(Path.GetExtension(id)[1..]));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}
