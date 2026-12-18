using System.Text;

namespace Ship.Ldap;

/// <summary>
/// The service account's password, read from a file and nowhere else: a Docker secret (<c>/run/secrets/...</c>) or any
/// file named by <see cref="EnvironmentVariable"/>. It is never taken from settings, environment values or the website, and
/// SHIP never writes it. The file is read again for each new connection, so a rotated password applies without a restart.
/// </summary>
public sealed class BindPasswordFile(string path)
{
    /// <summary>Names the file, in the style of <c>*_FILE</c> variables for Docker secrets.</summary>
    public const string EnvironmentVariable = "SHIP_LDAP_BIND_PASSWORD_FILE";

    /// <summary>Where the password is read from when <see cref="EnvironmentVariable"/> isn't set: a Docker secret named <c>ship_ldap_bind_password</c>.</summary>
    public const string DefaultPath = "/run/secrets/ship_ldap_bind_password";

    private const int MaxBytes = 1024;

    public string Path { get; } = path;

    /// <summary>The file named by the environment, or <see cref="DefaultPath"/>.</summary>
    public static BindPasswordFile FromEnvironment() =>
        new(Environment.GetEnvironmentVariable(EnvironmentVariable) is { Length: > 0 } path ? path : DefaultPath);

    /// <summary>Why the password can't be read (never anything about its content), or null when it can.</summary>
    public string? Problem()
    {
        try
        {
            _ = Read();
            return null;
        }
        catch (BindPasswordException ex)
        {
            return ex.Message;
        }
    }

    /// <summary>The password, without the line break most editors and <c>echo</c> leave at the end.</summary>
    /// <exception cref="BindPasswordException">The file is missing, unreadable, empty or too long.</exception>
    public string Read()
    {
        byte[] content;
        try
        {
            var info = new FileInfo(Path);
            if (!info.Exists)
            {
                throw new BindPasswordException($"The password file {Path} doesn't exist. Mount it as a Docker secret or set {EnvironmentVariable}.");
            }

            if (info.Length > MaxBytes)
            {
                throw new BindPasswordException($"The password file {Path} is larger than {MaxBytes} bytes, so it isn't a password.");
            }

            content = File.ReadAllBytes(Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BindPasswordException($"The password file {Path} can't be read: {ex.GetType().Name}.");
        }

        try
        {
            var text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(content).TrimEnd('\r', '\n');
            if (text.Length == 0)
            {
                throw new BindPasswordException($"The password file {Path} is empty.");
            }

            if (text.Any(c => c is '\0' or '\r' or '\n'))
            {
                throw new BindPasswordException($"The password file {Path} holds more than one line.");
            }

            return text;
        }
        catch (DecoderFallbackException)
        {
            throw new BindPasswordException($"The password file {Path} isn't UTF-8 text.");
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(content);
        }
    }

    public override string ToString() => Path;
}
