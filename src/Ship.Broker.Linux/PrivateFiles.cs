using System.Text;

namespace Ship.Broker.Linux;

/// <summary>Files only the broker's own user may read or write (mode 0600, in folders of mode 0700).</summary>
internal static class PrivateFiles
{
    /// <summary>Makes <paramref name="path"/> and any missing parents, the last one mode 0700.</summary>
    public static void CreateFolder(string path) => Ship.Ldap.PrivateFile.CreateFolder(path);

    /// <summary>A new file with mode 0600 from the start, so it is never readable by others, even briefly. Never opens an existing file.</summary>
    public static FileStream Create(string path) => Ship.Ldap.PrivateFile.Create(path);

    /// <summary>Applies mode 0600 to a file that's already in place.</summary>
    public static void Secure(string path) => Ship.Ldap.PrivateFile.Secure(path);

    /// <summary>Writes the file in one step: a new private file next to it that then takes its place.</summary>
    public static void Replace(string path, ReadOnlySpan<byte> content) => Ship.Ldap.PrivateFile.Replace(path, content);

    public static void Replace(string path, string text) => Replace(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text));
}
