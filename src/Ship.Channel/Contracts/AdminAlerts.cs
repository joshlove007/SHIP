namespace Ship.Channel;

public static class AdminAlertOperations
{
    /// <summary>No payload → <see cref="OfflineAlertSettings"/>: how the portal tells the admins that the broker is gone.</summary>
    public const string Offline = "alerts.offline";
}

/// <param name="Url">The webhook, or null when offline alerts are off or no webhook is set up.</param>
/// <param name="Secret">Signs the request; only with <paramref name="Url"/>.</param>
public sealed record OfflineAlertSettings(string? Url = null, string? Secret = null, bool AllowPrivateNetwork = false)
{
    public override string ToString() => $"{nameof(OfflineAlertSettings)} {{ On = {Url is not null} }}";
}
