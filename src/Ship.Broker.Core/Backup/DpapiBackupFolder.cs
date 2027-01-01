using System.Text;

namespace Ship.Broker.Core.Backup;

/// <summary>
/// The Windows broker's data folder, whose secrets are sealed with DPAPI for one computer: a backup holds them in clear
/// (inside its own encryption) and a restore seals them again for the computer it runs on. The DPAPI calls and the file
/// permissions are the host's.
/// </summary>
public abstract class DpapiBackupFolder(string folder) : BackupFolder(folder)
{
    public const string AnswerPepperEntropy = "SHIP Broker answer pepper v1";
    public const string AuthenticatorKeyEntropy = "SHIP Broker authenticator key v1";
    public const string MailPasswordEntropy = "SHIP Broker SMTP password v1";
    public const string PushTokenEntropy = "SHIP Broker push token v1 ";
    public const string AuthenticatorsEntropy = "SHIP Broker authenticators v1";
    public const string ResponsesEntropy = "SHIP Broker security answers v1";
    public const string PushDestinationsEntropy = "SHIP Broker push destinations v1";
    public const string PasskeysEntropy = "SHIP Broker passkeys v1";

    public override string Platform => "windows";

    /// <summary>The DPAPI entropy of a file, or null for one that isn't sealed.</summary>
    public static string? EntropyOf(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name switch
        {
            "answer-pepper.bin" => AnswerPepperEntropy,
            "authenticator-key.bin" => AuthenticatorKeyEntropy,
            "mail-password.bin" => MailPasswordEntropy,
            // Kept like a push token (MailPassword.OpenPushToken).
            "alert-webhook-secret.bin" => PushTokenEntropy + name,
            _ when name.StartsWith("authenticators/", StringComparison.Ordinal) => AuthenticatorsEntropy,
            _ when name.StartsWith("responses/", StringComparison.Ordinal) => ResponsesEntropy,
            _ when name.StartsWith("push/", StringComparison.Ordinal) => PushDestinationsEntropy,
            _ when name.StartsWith("passkeys/", StringComparison.Ordinal) => PasskeysEntropy,
            _ when IsPushToken(name) => PushTokenEntropy + name,
            _ => null,
        };
    }

    public override byte[] Open(string name, byte[] stored)
    {
        try
        {
            return EntropyOf(name) is { } entropy ? Unprotect(stored, Encoding.UTF8.GetBytes(entropy)) : stored;
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            throw new System.Security.Cryptography.CryptographicException($"{name} can't be decrypted on this computer; delete or replace it.", ex);
        }
    }

    public override byte[] Seal(string name, byte[] content) =>
        EntropyOf(name) is { } entropy ? Protect(content, Encoding.UTF8.GetBytes(entropy)) : content;

    protected abstract byte[] Protect(byte[] plain, byte[] entropy);

    protected abstract byte[] Unprotect(byte[] sealedBytes, byte[] entropy);
}
