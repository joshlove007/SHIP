using System.Net.Mail;

namespace Ship.Broker.Core.Notifications;

/// <summary>Picks the addresses a notice or reminder goes to, from what the directory holds.</summary>
public static class NotificationAddresses
{
    /// <summary>The usable addresses <paramref name="recipient"/> names, without duplicates; empty when there are none.</summary>
    public static IReadOnlyList<string> For(NotificationRecipient recipient, string? recoveryEmail, string? mail)
    {
        var recovery = Usable(recoveryEmail);
        var own = Usable(mail);
        IEnumerable<string?> picked = recipient switch
        {
            NotificationRecipient.RecoveryEmail => [recovery],
            NotificationRecipient.RecoveryEmailOrMail => [recovery ?? own],
            NotificationRecipient.Mail => [own],
            NotificationRecipient.Both => [recovery, own],
            _ => [],
        };
        return [.. picked.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>The address if it's a single plain email address, otherwise null.</summary>
    public static string? Usable(string? address)
    {
        var trimmed = address?.Trim();
        return !string.IsNullOrEmpty(trimmed) && trimmed.Length <= 320 && !trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) &&
               MailAddress.TryCreate(trimmed, out var parsed) && string.Equals(parsed.Address, trimmed, StringComparison.Ordinal) && parsed.DisplayName.Length == 0
            ? trimmed
            : null;
    }
}
