using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Registration;

/// <summary>What makes an account one that waits for approval.</summary>
public static class PendingRegistrations
{
    /// <summary>The most the console lists at once.</summary>
    public const int MaxListed = 100;

    /// <summary>Disabled, marked and never signed in, so accounts approved elsewhere and turned off later don't fill the list.</summary>
    public static string Filter =>
        "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2)(!(lastLogonTimestamp=*))" +
        $"(description={LdapFilter.Escape(RegistrationPolicy.PendingApprovalDescription)}))";

    /// <summary>How long after an account is made its password may be set and still count as the one chosen at registration.</summary>
    private static readonly TimeSpan PasswordAtRegistration = TimeSpan.FromMinutes(5);

    /// <summary>What a declined account's description says, followed by the day and the admin.</summary>
    public const string DeclinedDescription = "Declined (SHIP self-registration)";

    /// <summary>
    /// Disabled, still marked, never signed in, with the password it was registered with, and in the OU new accounts go in. An
    /// administrator who turned the account on, or changed the description, has decided already; an account someone has used,
    /// or whose password was set since, was approved whatever its description says.
    /// </summary>
    public static bool IsPending(AdminUserDetails user, string? createIn)
    {
        ArgumentNullException.ThrowIfNull(user);
        return !user.Summary.Enabled && user.LastLogon is null && !user.PasswordMustChange &&
            !(user.PasswordLastSet is { } set && user.Created is { } created && set > created + PasswordAtRegistration) &&
            string.Equals(user.Description, RegistrationPolicy.PendingApprovalDescription, StringComparison.Ordinal) &&
            !string.IsNullOrWhiteSpace(createIn) && Recovery.RecoveryEligibility.IsInAllowedOus(user.DistinguishedName, [createIn.Trim()]);
    }
}
