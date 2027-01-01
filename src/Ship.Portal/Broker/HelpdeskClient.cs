using System.Collections.Concurrent;
using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Embedding;

namespace Ship.Portal.Broker;

/// <summary>
/// Calls for the helpdesk. The broker checks the helpdesk group, the scope and the caller checks on every call; the cached
/// capabilities here only decide what the portal shows (the Home tile, the app bar link, the pages). Requests carry the browser's
/// address (<see cref="ClientAddress"/>), since <c>Admin:AllowedNetworks</c> limits the helpdesk like the admin console.
/// </summary>
internal sealed class HelpdeskClient(
    BrokerClient broker, HelpdeskCapabilitiesCache cache, ClientAddress address, SessionRevocations revocations, TimeProvider timeProvider, DockChanges changes)
{
    private static readonly TimeSpan CapabilitiesCacheTime = TimeSpan.FromMinutes(1);
    private const int MaxCachedSessions = 1000;

    private ConcurrentDictionary<string, (DateTimeOffset Fetched, string? Address, HelpdeskCapabilities Value)> _capabilities => cache.Items;

    /// <summary>What this session may do in the helpdesk, cached briefly per portal session and address.</summary>
    public async Task<BrokerResult<HelpdeskCapabilities>> GetCapabilitiesAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var key = user.FindFirstValue(ShipClaims.PortalSession);
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrEmpty(key))
        {
            return new BrokerResult<HelpdeskCapabilities>(null, BrokerErrorCodes.InvalidSession, null);
        }

        var now = timeProvider.GetUtcNow();
        if (_capabilities.TryGetValue(key, out var cached) && now - cached.Fetched < CapabilitiesCacheTime &&
            string.Equals(cached.Address, address.Verified, StringComparison.Ordinal))
        {
            return new BrokerResult<HelpdeskCapabilities>(cached.Value, null, null);
        }

        var session = Session(user);
        var result = await broker.CallAsync<HelpdeskCapabilities>(HelpdeskOperations.Capabilities, session, cancellationToken);
        if (result.Value is { } value)
        {
            Prune(now);
            _capabilities[key] = (now, session.ClientAddress, value);
        }

        return result;
    }

    /// <summary>Drops the cached capabilities, for example after the broker said the user isn't on the helpdesk any more.</summary>
    public void Forget(ClaimsPrincipal user)
    {
        if (user.FindFirstValue(ShipClaims.PortalSession) is { } key)
        {
            _capabilities.TryRemove(key, out _);
        }
    }

    public Task<BrokerResult<HelpdeskSearchResult>> SearchAsync(ClaimsPrincipal user, string? query, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskSearchResult>(HelpdeskOperations.Search, new HelpdeskSearchRequest(Session(user), query), cancellationToken);

    public Task<BrokerResult<HelpdeskUserCard>> GetAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskUserCard>(HelpdeskOperations.Get, Request(user, id), cancellationToken);

    public Task<BrokerResult<HelpdeskCodeSent>> SendCodeAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskCodeSent>(HelpdeskOperations.SendCode, Request(user, id), cancellationToken, timeout: TimeSpan.FromSeconds(30));

    public Task<BrokerResult<HelpdeskUserCard>> CheckCodeAsync(ClaimsPrincipal user, Guid id, string code, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskUserCard>(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(Session(user), Target(id), code), cancellationToken);

    public Task<BrokerResult<HelpdeskUserCard>> CheckAuthenticatorAsync(ClaimsPrincipal user, Guid id, string code, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskUserCard>(HelpdeskOperations.CheckAuthenticator, new HelpdeskCodeRequest(Session(user), Target(id), code), cancellationToken);

    public Task<BrokerResult<HelpdeskQuestions>> GetQuestionsAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskQuestions>(HelpdeskOperations.Questions, Request(user, id), cancellationToken);

    public Task<BrokerResult<HelpdeskUserCard>> CheckAnswersAsync(ClaimsPrincipal user, Guid id, IReadOnlyList<HelpdeskAnswer> answers, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskUserCard>(HelpdeskOperations.CheckAnswers, new HelpdeskAnswersRequest(Session(user), Target(id), answers), cancellationToken,
            timeout: TimeSpan.FromSeconds(30));

    /// <summary>Resets the user's password; once one is set (not when a set-password link was only sent), their SHIP sessions end.</summary>
    public async Task<BrokerResult<HelpdeskResetResult>> ResetPasswordAsync(
        ClaimsPrincipal user, Guid id, HelpdeskResetMode mode, string? password, bool mustChange, bool unlock, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<HelpdeskResetResult>(HelpdeskOperations.ResetPassword,
            new HelpdeskResetRequest(Session(user), Target(id), mode, password, mustChange, unlock), cancellationToken);
        if (result.Value is { LinkSentTo: null, Link: null } reset && reset.User.Summary.Id == id)
        {
            revocations.PasswordResetByAdmin(user, reset.Sid, reset.User.Summary.SamAccountName);
            changes.User(id);
        }

        return result;
    }

    /// <summary>The rules a typed password for this user must meet: their fine-grained password policy's or the domain's, and SHIP's.</summary>
    public Task<BrokerResult<HelpdeskPasswordRules>> GetPasswordRulesAsync(ClaimsPrincipal user, Guid id, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskPasswordRules>(HelpdeskOperations.PasswordRules, Request(user, id), cancellationToken);

    /// <summary>Unlock, clear security questions, reset the authenticator app or remove passkeys.</summary>
    public async Task<BrokerResult<HelpdeskUserCard>> RunAsync(ClaimsPrincipal user, Guid id, HelpdeskAction action, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<HelpdeskUserCard>(action switch
        {
            HelpdeskAction.Unlock => HelpdeskOperations.Unlock,
            HelpdeskAction.ClearQuestions => HelpdeskOperations.ClearQuestions,
            HelpdeskAction.ResetAuthenticator => HelpdeskOperations.ResetAuthenticator,
            HelpdeskAction.RemovePasskeys => HelpdeskOperations.RemovePasskeys,
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        }, Request(user, id), cancellationToken);
        if (result.Value is not null)
        {
            changes.User(id);
        }

        return result;
    }

    public Task<BrokerResult<HelpdeskLinkInfo>> CheckLinkAsync(string token, CancellationToken cancellationToken) =>
        broker.CallAsync<HelpdeskLinkInfo>(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(token), cancellationToken);

    /// <summary>
    /// Sets the password with a set-password link; once set, every SHIP session of the account ends. The browser's address goes
    /// into the notice the account's owner gets.
    /// </summary>
    public async Task<BrokerResult<HelpdeskLinkResetResult>> UseLinkAsync(string token, string newPassword, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<HelpdeskLinkResetResult>(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, newPassword), cancellationToken,
            clientAddress: address.Value);
        if (result.Value is { } set)
        {
            revocations.PasswordSetWithLink(set.Sid, set.SamAccountName);
        }

        return result;
    }

    /// <summary>What to tell the helpdesk user when a call failed (session errors are handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            BrokerErrorCodes.UnknownOperation => "The SHIP broker on your domain controller needs an update before the helpdesk can be used.",
            BrokerErrorCodes.Unavailable or BrokerErrorCodes.Busy or BrokerErrorCodes.InvalidRequest => Components.Common.ShipText.Describe(result.ErrorCode),
            AdminErrorCodes.OutsideAllowedNetworks => Components.Common.ShipText.HelpdeskOutsideAllowedNetworks,
            _ when !string.IsNullOrWhiteSpace(result.ErrorMessage) => result.ErrorMessage,
            _ => Components.Common.ShipText.SomethingWentWrong,
        };
    }

    private HelpdeskUserRequest Request(ClaimsPrincipal user, Guid id) => new(Session(user), Target(id));

    private SessionRequest Session(ClaimsPrincipal user) => ShipClaims.ToSessionRequest(user, address);

    private static string Target(Guid id) => id.ToString("D");

    private void Prune(DateTimeOffset now)
    {
        if (_capabilities.Count < MaxCachedSessions)
        {
            return;
        }

        foreach (var (key, entry) in _capabilities)
        {
            if (now - entry.Fetched >= CapabilitiesCacheTime)
            {
                _capabilities.TryRemove(key, out _);
            }
        }
    }
}

/// <summary>The capabilities <see cref="HelpdeskClient"/> remembers for a minute, by portal session, shared by every request and circuit.</summary>
internal sealed class HelpdeskCapabilitiesCache
{
    public ConcurrentDictionary<string, (DateTimeOffset Fetched, string? Address, HelpdeskCapabilities Value)> Items { get; } = new(StringComparer.Ordinal);
}
