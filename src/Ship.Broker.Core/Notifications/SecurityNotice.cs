namespace Ship.Broker.Core.Notifications;

/// <summary>A security notice waiting to go out. It holds no secrets: what happened, to which account, when and from where.</summary>
/// <param name="ClientAddress">The browser's IP address as the portal reported it, for changes the owner made themselves.</param>
/// <param name="Admin">The admin's (or helpdesk user's) display name, for changes they made.</param>
/// <param name="Browser">"Edge on Windows" and the like, for <see cref="SecurityEvent.NewSignIn"/>.</param>
/// <param name="ByHelpdesk">The change was made by (or, for a set-password link, sent by) the helpdesk user named in <paramref name="Admin"/>.</param>
/// <param name="Actor">Who made the change (sAMAccountName and SID, from the request's audit scope), for the audit lines of the events about sending it.</param>
public sealed record SecurityNotice(
    SecurityEvent Kind, string Sid, string SamAccountName, DateTimeOffset At, string? ClientAddress = null, string? Admin = null, string? Browser = null,
    bool ByHelpdesk = false, (string Name, string Sid)? Actor = null);
