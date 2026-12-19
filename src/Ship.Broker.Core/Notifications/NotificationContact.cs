namespace Ship.Broker.Core.Notifications;

/// <summary>An account and the addresses a notice could go to.</summary>
public sealed record NotificationContact(DirectoryAccount Account, string? RecoveryEmail, string? Mail);
