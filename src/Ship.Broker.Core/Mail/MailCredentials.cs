using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// Ties the stored SMTP password to the server it was entered for. An admin who can change the Mail settings must not be
/// able to point them at a server of their own and have the broker sign in there with the stored password, so the password
/// is only ever sent to the server, port, encryption and username it was saved with. Changing any of those means entering
/// the password again.
/// </summary>
public sealed partial class MailCredentials(IMailPasswordStore store, IOptionsMonitor<MailPolicy> policy, ILogger<MailCredentials> logger)
{
    public const string ReenterMessage =
        "The SMTP password was saved for a different server or username than the Mail settings now name, so SHIP won't send it. " +
        "Enter the password again in Settings (Mail), or run: ship-broker mail set-password";

    public bool IsSet => store.Exists;

    /// <summary>A fingerprint of where the password goes: server, port, encryption and username.</summary>
    public static string Endpoint(MailPolicy mail)
    {
        ArgumentNullException.ThrowIfNull(mail);
        var text = string.Join('|', "v1", (mail.Host ?? string.Empty).Trim().ToLowerInvariant(), mail.EffectivePort, mail.Security, (mail.Username ?? string.Empty).Trim());
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Saves the password for the server <paramref name="mail"/> names (used by <c>ship-broker mail set-password</c>).</summary>
    public static void Save(IMailPasswordStore store, MailPolicy mail, string password)
    {
        ArgumentNullException.ThrowIfNull(store);
        store.Save(password, Endpoint(mail));
    }

    /// <summary>The password, if it was saved for the server <paramref name="mail"/> names; otherwise it throws, saying to enter it again.</summary>
    /// <exception cref="InvalidOperationException">No password is stored, or it was stored for another server or username.</exception>
    public static string PasswordFor(IMailPasswordStore store, MailPolicy mail)
    {
        ArgumentNullException.ThrowIfNull(store);
        if (!store.Exists)
        {
            throw new InvalidOperationException("The SMTP password isn't set. Set it in Settings (Mail), or run: ship-broker mail set-password");
        }

        if (!string.Equals(store.Endpoint, Endpoint(mail), StringComparison.Ordinal))
        {
            throw new InvalidOperationException(ReenterMessage);
        }

        return store.Load() ?? throw new InvalidOperationException("The SMTP password isn't set. Set it in Settings (Mail), or run: ship-broker mail set-password");
    }

    /// <summary>Saves the password for the server the Mail settings name now (Settings saves the policy before secrets).</summary>
    public void Save(string password) => Save(store, policy.CurrentValue, password);

    public void Clear() => store.Delete();

    /// <summary>Like <see cref="PasswordFor(IMailPasswordStore, MailPolicy)"/>, logging when the password is held back.</summary>
    public string PasswordFor(MailPolicy mail)
    {
        try
        {
            return PasswordFor(store, mail);
        }
        catch (InvalidOperationException) when (store.Exists)
        {
            LogHeldBack(logger, mail.Host ?? string.Empty, mail.Username ?? string.Empty);
            throw;
        }
    }

    [LoggerMessage(EventId = 8008, Level = LogLevel.Warning, Message = "The SMTP password wasn't sent to {Host} for {Username}: it was saved for a different server or username. Enter it again in Settings (Mail) or with ship-broker mail set-password.")]
    private static partial void LogHeldBack(ILogger logger, string host, string username);
}
