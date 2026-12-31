using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Entra;

/// <summary>
/// <see cref="EntraOperations.SignIn"/>: checks the ID token the portal got from Microsoft, finds the AD account it
/// belongs to, applies the same rules as a password sign-in (including the ones Windows would check at logon: expiry,
/// lockout, password state), and issues a session ticket whose sign-in time is the token's <c>auth_time</c>.
/// </summary>
public sealed partial class EntraSignInOperation(
    EntraTokenValidator validator,
    IAccountDirectory accounts,
    IEntraDirectory directory,
    SignInThrottle throttle,
    SignInSecondStep secondStep,
    IAdminDirectory adminDirectory,
    IOptionsMonitor<EntraSignInPolicy> policy,
    EntraSignInTimeStatus signInTime,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    TimeProvider timeProvider,
    ILogger<EntraSignInOperation> logger) : IBrokerOperation
{
    public const string MfaMethod = "mfa";
    private const int MaxSidLength = 184;

    public string Name => EntraOperations.SignIn;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<EntraSignInRequest>(request, out var input) ||
            string.IsNullOrEmpty(input.IdToken) || input.IdToken.Length > EntraTokenValidator.MaxTokenLength ||
            string.IsNullOrEmpty(input.Nonce) ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId) ||
            !BrokerRequests.IsValidEnrolled(input.Enrolled))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var settings = policy.CurrentValue;
        if (!settings.IsAvailable)
        {
            LogUnavailable(logger, settings.Enabled ? $"the EntraSignIn settings in policy.json can't be used: {settings.ConfigurationProblem}" : "it's turned off");
            return BrokerResponse.Fail(request.Id, EntraErrorCodes.Disabled, "Sign in with Microsoft isn't turned on.");
        }

        // The nonce is derived from the portal session, so a token only opens the browser session that asked for it.
        var expectedNonce = EntraSignIn.NonceFor(input.PortalSessionId);
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(input.Nonce), Encoding.UTF8.GetBytes(expectedNonce)))
        {
            LogTokenRefused(logger, "the nonce doesn't belong to the portal session");
            return InvalidToken(request);
        }

        var check = await validator.ValidateAsync(input.IdToken, expectedNonce, settings, cancellationToken);
        if (check.KeysUnavailable)
        {
            return BrokerResponse.Fail(request.Id, EntraErrorCodes.KeysUnavailable,
                "SHIP couldn't reach Microsoft to check your sign-in. Try again shortly, or sign in with your password.");
        }

        if (check.Identity is not { } identity)
        {
            LogTokenRefused(logger, check.Problem ?? "it couldn't be verified");
            return InvalidToken(request);
        }

        // A matter of the app registration, whoever's token it is.
        signInTime.Record(identity.AuthenticatedAt);

        var (account, matchedBy, byName) = await FindAccountAsync(identity, settings.AccountMatching, cancellationToken);
        if (account is null)
        {
            LogSignInRefused(logger, identity.Label, !byName && identity.OnPremisesSid is null
                ? "the token has no on-premises SID (onprem_sid). Add onprem_sid as an optional ID token claim on the app registration (Token configuration), or the user isn't synced from AD"
                : $"no AD account matches its {matchedBy}");
            return NoAccount(request);
        }

        AuditScope.AddTarget(null, account.Sid);
        // Nobody types anything in a silent attempt and Microsoft alone says who it is, so there's nothing to guess: its
        // refusals aren't counted against the budget password sign-ins share. An account that used it up is still refused.
        if (!(input.Silent ? throttle.HasAttemptLeft(account.Sid) : throttle.TryReserveAttempt(account.Sid)))
        {
            LogSignInRefused(logger, account.SamAccountName, "throttled after repeated attempts");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many attempts. Wait a few minutes and try again.");
        }

        if (!AccountPolicy.CanSignIn(account))
        {
            LogSignInRefused(logger, account.SamAccountName, "account may not use SHIP");
            return NoAccount(request);
        }

        // No Windows logon happens, so check what it would have refused: an expired or locked-out account.
        var state = await directory.GetAccountStateAsync(account, cancellationToken);
        if (StateRefusal(state) is { } refusal)
        {
            LogSignInRefused(logger, account.SamAccountName, refusal);
            return NoAccount(request);
        }

        // A name can be claimed by a cloud-only Entra user, so it never opens an account that can administer anything.
        if (byName && await ProtectionAsync(account, state!, cancellationToken) is { } protection)
        {
            LogSignInRefused(logger, account.SamAccountName, $"matched by user principal name, which is never used for {protection}");
            return NoAccount(request);
        }

        if (settings.AllowedGroups.Count > 0 && !await IsInAllowedGroupAsync(account, settings.AllowedGroups, cancellationToken))
        {
            LogSignInRefused(logger, account.SamAccountName, "not a member of any group in AllowedGroups");
            return NoAccount(request);
        }

        if (settings.RequireMfa && !identity.AuthenticationMethods.Contains(MfaMethod, StringComparer.OrdinalIgnoreCase))
        {
            LogSignInRefused(logger, account.SamAccountName, identity.AuthenticationMethods.Count == 0
                ? "the policy requires multifactor authentication and the token has no amr claim at all. Add amr to optionalClaims.idToken in the app registration's Manifest (Token configuration doesn't list it)"
                : "the policy requires multifactor authentication and the token doesn't show it (amr)");
            return BrokerResponse.Fail(request.Id, EntraErrorCodes.MfaRequired,
                "This sign-in needs multifactor authentication. Sign in with Microsoft again and complete the extra verification.");
        }

        if (state!.PasswordExpired || state.MustChangePassword)
        {
            // Like a password sign-in: the person proved who they are, but must change the password before using SHIP.
            throttle.Reset(account.Sid);
            LogSignInRefused(logger, account.SamAccountName, "password must be changed");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordChangeRequired, "Your password has expired and must be changed.");
        }

        throttle.Reset(account.Sid);
        AuditScope.SetActor(account);
        var provenMfa = identity.AuthenticationMethods.Contains(MfaMethod, StringComparer.OrdinalIgnoreCase);
        var (response, signedIn) = await secondStep.FinishAsync(
            request, account, input.PortalSessionId, EntraSignIn.Method, identity.AuthenticatedAt, provenMfa, input.Enrolled, cancellationToken);
        if (signedIn)
        {
            LogSignedIn(logger, account.SamAccountName, matchedBy);
        }

        return response;
    }

    private async Task<(DirectoryAccount? Account, string MatchedBy, bool ByName)> FindAccountAsync(
        EntraIdentity identity, EntraAccountMatching matching, CancellationToken cancellationToken)
    {
        var bySid = matching != EntraAccountMatching.UserPrincipalName && (identity.OnPremisesSid is not null || matching == EntraAccountMatching.OnPremisesSid);
        if (bySid)
        {
            const string how = "on-premises SID (onprem_sid)";
            return identity.OnPremisesSid is { Length: <= MaxSidLength } sid && sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                ? (await accounts.FindBySidAsync(sid, cancellationToken), how, false)
                : (null, how, false);
        }

        const string byName = "user principal name (upn)";
        return identity.UserPrincipalName is { } upn && IsUserPrincipalName(upn)
            ? (await directory.FindByUserPrincipalNameAsync(upn, cancellationToken), byName, true)
            : (null, byName, true);
    }

    private string? StateRefusal(EntraAccountState? state) =>
        state is null ? "its account state (expiry, lockout, password) couldn't be read"
        : state.AccountExpires is { } expires && expires <= timeProvider.GetUtcNow() ? "account expired"
        : state.LockedOut ? "account locked out"
        : null;

    /// <summary>Why the account counts as able to administer something (for the log), or null.</summary>
    private async Task<string?> ProtectionAsync(DirectoryAccount account, EntraAccountState state, CancellationToken cancellationToken)
    {
        if (state.AdminCount != 0 || state.GroupSids is null || state.GroupSids.Any(RecoveryEligibility.IsProtectedGroup))
        {
            return "protected (administrative) accounts";
        }

        // Without usable Admin settings, the account can't be shown not to be an admin, so a name match isn't trusted.
        if (adminPolicy.CurrentOrNull() is not { } admins)
        {
            return "any account while the Admin settings in policy.json can't be used";
        }

        return admins.ConsoleEnabled && await adminDirectory.IsMemberOfGroupAsync(account, admins.Group!.Trim(), cancellationToken)
            ? "members of the SHIP admin group"
            : null;
    }

    private async Task<bool> IsInAllowedGroupAsync(DirectoryAccount account, IReadOnlyList<string> groups, CancellationToken cancellationToken)
    {
        foreach (var group in groups.Where(group => !string.IsNullOrWhiteSpace(group)))
        {
            if (await directory.IsMemberOfGroupAsync(account, group.Trim(), cancellationToken))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsUserPrincipalName(string value) =>
        value.Length <= 256 && value.IndexOf('@', StringComparison.Ordinal) > 0 && !value.Any(char.IsControl);

    private static BrokerResponse InvalidToken(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, EntraErrorCodes.InvalidToken, "Your Microsoft sign-in couldn't be verified. Try again.");

    private static BrokerResponse NoAccount(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, EntraErrorCodes.NoAccount,
            "Your Microsoft account isn't linked to an account that can sign in here. Sign in with your username and password instead, or ask an administrator.");

    [LoggerMessage(EventId = 1101, Level = LogLevel.Information, Message = "Sign-in with Microsoft Entra ID succeeded for {Account} (matched by {MatchedBy}).")]
    private static partial void LogSignedIn(ILogger logger, string account, string matchedBy);

    [LoggerMessage(EventId = 1102, Level = LogLevel.Warning, Message = "Sign-in with Microsoft Entra ID refused for {Account}: {Reason}.")]
    private static partial void LogSignInRefused(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 1103, Level = LogLevel.Warning, Message = "Sign-in with Microsoft Entra ID refused: the ID token was rejected because {Reason}.")]
    private static partial void LogTokenRefused(ILogger logger, string reason);

    [LoggerMessage(EventId = 1105, Level = LogLevel.Warning, Message = "Sign-in with Microsoft Entra ID refused because {Reason}.")]
    private static partial void LogUnavailable(ILogger logger, string reason);
}
