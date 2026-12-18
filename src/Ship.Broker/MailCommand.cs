using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using MailKit;
using MailKit.Security;
using MimeKit;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;

namespace Ship.Broker;

/// <summary><c>ship-broker mail set-password</c> and <c>ship-broker mail test &lt;address&gt;</c>.</summary>
internal static class MailCommand
{
    public static async Task<int> SetPasswordAsync()
    {
        if (!await IsElevatedAsync())
        {
            return 1;
        }

        var settings = await LoadTrustedPolicyAsync();
        if (settings is null)
        {
            return 1;
        }

        var account = string.IsNullOrWhiteSpace(settings.Username) ? "the SMTP account" : settings.Username;
        var password = ReadSecret($"Password for {account}: ");
        if (string.IsNullOrEmpty(password))
        {
            await Console.Error.WriteLineAsync("Nothing entered; the password wasn't changed.");
            return 1;
        }

        if (!Console.IsInputRedirected && ReadSecret("Type it again: ") != password)
        {
            await Console.Error.WriteLineAsync("The two entries didn't match; the password wasn't changed.");
            return 1;
        }

        // Bound to the server policy.json names now; changing it later means entering the password again.
        MailCredentials.Save(new MailPasswordFile(), settings, password);
        Console.WriteLine($"Saved, encrypted, to {MailPassword.DefaultPath} (readable only by SYSTEM and Administrators).");
        if (string.IsNullOrWhiteSpace(settings.Username))
        {
            Console.WriteLine("Note: policy.json has no Mail:Username yet, so the password won't be used until you add one (in Settings or policy.json).");
        }

        Console.WriteLine("Check it with: ship-broker mail test you@example.com");
        return 0;
    }

    public static async Task<int> TestAsync(string address)
    {
        if (!await IsElevatedAsync())
        {
            return 1;
        }

        if (!MailboxAddress.TryParse(address, out _))
        {
            await Console.Error.WriteLineAsync($"'{address}' isn't an email address.");
            return 1;
        }

        var settings = await LoadTrustedPolicyAsync();
        if (settings is null)
        {
            return 1;
        }

        var store = new MailPasswordFile();
        var mailer = new SmtpBrokerMailer(() => settings, mail => MailCredentials.PasswordFor(store, mail), () => store.Exists);
        if (!mailer.IsConfigured)
        {
            await Console.Error.WriteLineAsync(SmtpBrokerMailer.HasServer(settings)
                ? "policy.json names an SMTP username but no password is stored. Run: ship-broker mail set-password"
                : $"Mail isn't configured. Set it up in Settings (Mail), or add a \"Mail\" section with at least Host and From to {PolicyFile.DefaultPath}.");
            return 1;
        }

        Console.WriteLine($"Sending a test message to {address} through {settings.Host}:{settings.EffectivePort} ({settings.Security}) ...");
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            await mailer.SendAsync(
                new BrokerMail(
                    address,
                    "SHIP test message",
                    $"This is a test message from the SHIP broker on {Environment.MachineName}. If you can read it, mail works.\n"),
                timeout.Token);
        }
        catch (Exception ex) when (ex is IOException or SocketException or SslHandshakeException or AuthenticationException or
                                       CommandException or ProtocolException or OperationCanceledException or
                                       CryptographicException or InvalidOperationException or ParseException)
        {
            await Console.Error.WriteLineAsync($"Sending failed: {ex.Message}");
            return 2;
        }

        Console.WriteLine("Sent. Check the inbox (and the spam folder).");
        return 0;
    }

    /// <summary>
    /// The Mail settings, but only from a settings folder that passed the same ownership and permission checks the service
    /// makes: policy.json decides which server the stored SMTP password is sent to. Null (after saying why) otherwise.
    /// </summary>
    private static async Task<MailPolicy?> LoadTrustedPolicyAsync()
    {
        if (BrokerDataDirectory.Ensure())
        {
            await Console.Error.WriteLineAsync($"{BrokerDataDirectory.Path} could be changed by other users, so its contents were discarded. Pair the broker again, then set up mail.");
            return null;
        }

        var (policy, error) = PolicyFile.Load();
        if (error is not null)
        {
            await Console.Error.WriteLineAsync($"{PolicyFile.DefaultPath} can't be read: {error}");
            return null;
        }

        try
        {
            return BrokerPolicy.Read<MailPolicy>(policy, MailPolicy.SectionName);
        }
        catch (InvalidOperationException ex)
        {
            await Console.Error.WriteLineAsync(ex.Message);
            return null;
        }
    }

    private static async Task<bool> IsElevatedAsync()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            return true;
        }

        await Console.Error.WriteLineAsync("Run this from an elevated (Run as administrator) PowerShell window.");
        return false;
    }

    /// <summary>Reads a line without showing it. Piped input (for scripts) is read as a plain line.</summary>
    private static string? ReadSecret(string prompt)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected)
        {
            return Console.ReadLine();
        }

        var builder = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            switch (key.Key)
            {
                case ConsoleKey.Enter:
                    Console.WriteLine();
                    return builder.ToString();
                case ConsoleKey.Backspace:
                    if (builder.Length > 0)
                    {
                        builder.Length--;
                    }

                    break;
                default:
                    if (!char.IsControl(key.KeyChar))
                    {
                        builder.Append(key.KeyChar);
                    }

                    break;
            }
        }
    }
}
