using System.Security.Claims;
using Ship.Portal.Hosting;

namespace Ship.Portal.Favorites;

/// <summary>
/// Which admins turned on Advanced on Home mode's pages: an empty file per admin under <c>advanced/</c> in the portal's data
/// folder, named like their pins (a hash of their SID). No file means off. It only changes what a page shows, never what
/// anyone may do.
/// </summary>
public sealed class AdvancedView(string dataPath)
{
    public const string FolderName = "advanced";

    private readonly string _folder = Path.Combine(dataPath, FolderName);

    public bool IsOn(ClaimsPrincipal user) => AdminPins.KeyFor(user) is { } key && File.Exists(Path.Combine(_folder, key));

    /// <returns>False when it couldn't be saved.</returns>
    public bool Set(ClaimsPrincipal user, bool on)
    {
        if (AdminPins.KeyFor(user) is not { } key)
        {
            return false;
        }

        try
        {
            var path = Path.Combine(_folder, key);
            if (on)
            {
                PrivateDirectory.Ensure(_folder);
                File.WriteAllBytes(path, []);
            }
            else if (File.Exists(path))
            {
                File.Delete(path);
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
