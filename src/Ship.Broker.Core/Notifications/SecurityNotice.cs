namespace Ship.Broker.Core.Notifications;

/// <summary>A security notice waiting to go out. It holds no secrets: what happened, to which account, when and from where.</summary>
/// <param name="ClientAddress">The browser's IP address as the portal reported it, for changes the owner made themselves.</param>
/// <param name="Admin">The admin's display name, for changes an admin made.</param>
/// <param name="Browser">"Edge on Windows" and the like, for <see cref="SecurityEvent.NewSignIn"/>.</param>
public sealed record SecurityNotice(
    SecurityEvent Kind, string Sid, string SamAccountName, DateTimeOffset At, string? ClientAddress = null, string? Admin = null, string? Browser = null);
