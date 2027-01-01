using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;
using Ship.WebAuthn;

namespace Ship.Broker.Core.Passkeys;

/// <summary><see cref="PasskeyOperations.Mine"/>.</summary>
public sealed class PasskeyMineOperation(Passkeys passkeys) : IBrokerOperation
{
    public string Name => PasskeyOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (caller, refusal) = await passkeys.EnterAsync(request, input, change: null, cancellationToken);
        if (caller is null)
        {
            // Turned off is an answer here, not an error: the page just leaves passkeys out.
            return refusal!.ErrorCode == PasskeyErrorCodes.Disabled ? BrokerResponse.Ok(request.Id, new PasskeyStatus(false, [], null)) : refusal;
        }

        return await passkeys.ReadAsync(caller, cancellationToken) is { } stored
            ? BrokerResponse.Ok(request.Id, Passkeys.Status(caller, stored))
            : BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
    }
}

/// <summary><see cref="PasskeyOperations.BeginAdd"/>: a new challenge for the signed-in browser session.</summary>
public sealed class PasskeyBeginAddOperation(Passkeys passkeys, PendingPasskeys pending) : IBrokerOperation
{
    private const string Change = "add";

    public string Name => PasskeyOperations.BeginAdd;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // Adding a passkey is one flow: the browser's step (a phone's QR code, a security key) can take minutes.
        Sessions.ConfirmFlow.Join(Passkeys.AddFlow);
        var (caller, refusal) = await passkeys.EnterAsync(request, input, Change, cancellationToken);
        if (caller is null)
        {
            return refusal!;
        }

        var account = caller.Session.Account;
        if (await passkeys.ReadAsync(caller, cancellationToken) is not { } stored)
        {
            return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
        }

        if (await passkeys.RequireSecondFactorAsync(request, caller, stored, cancellationToken) is { } unproven)
        {
            return unproven;
        }

        if (stored.Count >= Passkeys.MaxPerAccount)
        {
            return passkeys.Refuse(request, Change, account.SamAccountName, "the account has the most it may", PasskeyErrorCodes.TooMany,
                "You have as many passkeys as SHIP keeps. Remove one first.");
        }

        var start = PasskeyRegistration.Begin(
            caller.Site, "SHIP", caller.User, account.SamAccountName,
            string.IsNullOrWhiteSpace(account.DisplayName) ? account.SamAccountName : account.DisplayName, stored);
        return pending.TryAdd(input.PortalSessionId, caller.User, start)
            ? BrokerResponse.Ok(request.Id, new PasskeySetup(start.OptionsJson))
            : BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "Too many passkeys are being set up. Try again in a moment.");
    }
}

/// <summary><see cref="PasskeyOperations.CompleteAdd"/>: checks the browser's answer and keeps the public key.</summary>
public sealed partial class PasskeyCompleteAddOperation(
    Passkeys passkeys, PendingPasskeys pending, SecurityNotices notices, ILogger<PasskeyCompleteAddOperation> logger) : IBrokerOperation
{
    private const string Change = "add";
    private const string StartAgain = "That passkey couldn't be added. Start again.";

    public string Name => PasskeyOperations.CompleteAdd;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasskeyAddRequest>(request, out var input) || input is not { Session: not null, Name: not null, ResponseJson: not null } ||
            CleanName(input.Name) is not { } name)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        Sessions.ConfirmFlow.Join(Passkeys.AddFlow);
        // A challenge that expired or was used is refused as such, before any confirm is asked for, and isn't taken yet:
        // a confirm and the same answer sent again still works.
        var (caller, refusal) = await passkeys.EnterAsync(request, input.Session, Change, cancellationToken,
            (account, user) => pending.Has(input.Session.PortalSessionId, user)
                ? null
                : passkeys.Refuse(request, Change, account, "no setup was waiting (expired or already used)", PasskeyErrorCodes.NotAccepted, StartAgain));
        if (caller is null)
        {
            return refusal!;
        }

        var account = caller.Session.Account;
        if (pending.Take(input.Session.PortalSessionId, caller.User) is not { } start)
        {
            return passkeys.Refuse(request, Change, account.SamAccountName, "no setup was waiting (expired or already used)", PasskeyErrorCodes.NotAccepted, StartAgain);
        }

        // A lookup that can't be answered is the store being unavailable, not an answer that didn't check out.
        var lookupFailed = false;
        async Task<bool> IsTakenAsync(string id, CancellationToken token)
        {
            if (await passkeys.IsTakenAsync(id, account.SamAccountName, token) is { } taken)
            {
                return taken;
            }

            lookupFailed = true;
            throw new PasskeyException("The stored passkeys couldn't be read.");
        }

        Passkey added;
        try
        {
            added = await PasskeyRegistration.CompleteAsync(caller.Site, "SHIP", start, input.ResponseJson, name, passkeys.Now, IsTakenAsync, cancellationToken);
        }
        catch (PasskeyException) when (lookupFailed)
        {
            return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
        }
        catch (PasskeyException ex)
        {
            return passkeys.Refuse(request, Change, account.SamAccountName, ex.InnerException?.Message ?? ex.Message, PasskeyErrorCodes.NotAccepted, StartAgain);
        }

        await passkeys.Gate.WaitAsync(cancellationToken);
        try
        {
            if (await passkeys.ReadAsync(caller, cancellationToken) is not { } stored)
            {
                return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
            }

            // This very one already there (the same answer sent twice) is a duplicate, whatever else holds.
            if (stored.Any(passkey => passkey.Id == added.Id))
            {
                return passkeys.Refuse(request, Change, account.SamAccountName, "it's already there", PasskeyErrorCodes.NotAccepted, StartAgain);
            }

            // Again, against what's there now: another window may have added the first one meanwhile.
            if (await passkeys.RequireSecondFactorAsync(request, caller, stored, cancellationToken) is { } unproven)
            {
                return unproven;
            }

            if (stored.Count >= Passkeys.MaxPerAccount)
            {
                return passkeys.Refuse(request, Change, account.SamAccountName, "it's already there, or the account has the most it may",
                    PasskeyErrorCodes.NotAccepted, StartAgain);
            }

            // Recorded now because it can't be worked out later: what counts at sign-in can go by it.
            var ticket = caller.Session.Ticket;
            added = added with { AddedWithSecondFactor = ticket.HasMfa, AddedAmr = [.. ticket.Amr] };
            // Added to the list as it is in the store now, not the one read above: another broker may have added one meanwhile.
            IReadOnlyList<Passkey> all;
            try
            {
                if (await passkeys.AddAsync(caller, added, requireEmpty: !caller.Session.Ticket.HasMfa, cancellationToken) is not { } saved)
                {
                    return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
                }

                all = saved;
            }
            catch (PasskeyListNotEmptyException)
            {
                // Another window or broker added the account's first meanwhile: this session may not add a second.
                return passkeys.Refuse(request, Change, account.SamAccountName, "the account has a passkey now and this session didn't prove a second factor",
                    PasskeyErrorCodes.SecondFactorRequired,
                    "You can't add another passkey yet: that needs a second step at sign-in. Set up an authenticator app first; then a passkey can stand in for its code.");
            }
            catch (PasskeyIdTakenException)
            {
                return passkeys.Refuse(request, Change, account.SamAccountName, "its credential ID is already registered, or the account has the most it may", PasskeyErrorCodes.NotAccepted, StartAgain);
            }

            LogAdded(logger, account.SamAccountName, name, added.BackupEligible);
            notices.ByOwner(SecurityEvent.PasskeyAdded, account, request);
            // Done: the next passkey is another action, and asks again under Every time.
            ticket.Use?.Finish();
            return BrokerResponse.Ok(request.Id, Passkeys.Status(caller, all));
        }
        finally
        {
            passkeys.Gate.Release();
        }
    }

    // What the person typed, without control or direction characters that could disguise a log line or a list entry.
    private static string? CleanName(string name)
    {
        var clean = new string([.. name.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)]).Trim();
        return clean.Length is > 0 and <= PasskeyAddRequest.MaxNameLength ? clean : null;
    }

    [LoggerMessage(EventId = 7800, Level = LogLevel.Information, Message = "{Account} added the passkey \"{Name}\" (can be synced: {Synced}).")]
    private static partial void LogAdded(ILogger logger, string account, string name, bool synced);
}

/// <summary><see cref="PasskeyOperations.Remove"/>.</summary>
public sealed partial class PasskeyRemoveOperation(Passkeys passkeys, SecurityNotices notices, ILogger<PasskeyRemoveOperation> logger) : IBrokerOperation
{
    public string Name => PasskeyOperations.Remove;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasskeyRemoveRequest>(request, out var input) || input is not { Session: not null, Id: not null })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (caller, refusal) = await passkeys.EnterAsync(request, input.Session, "remove", cancellationToken);
        if (caller is null)
        {
            return refusal!;
        }

        await passkeys.Gate.WaitAsync(cancellationToken);
        try
        {
            if (await passkeys.ReadAsync(caller, cancellationToken) is not { } stored)
            {
                return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
            }

            // Already gone (removed in another window) is the state that was asked for.
            if (stored.FirstOrDefault(passkey => passkey.Id == input.Id) is not { } removed)
            {
                return BrokerResponse.Ok(request.Id, Passkeys.Status(caller, stored));
            }

            // One that counts at sign-in is a way in: someone with only the password mustn't swap it for their own.
            if (Passkeys.CountsAtSignIn(removed, caller.Site) && !caller.Session.Ticket.HasMfa)
            {
                return passkeys.Refuse(request, "remove", caller.Session.Account.SamAccountName,
                    "the passkey counts at sign-in and this session didn't prove a second factor", PasskeyErrorCodes.SecondFactorRequired,
                    "Removing this passkey needs a sign-in with a second step: a code from your authenticator app, a recovery code or a passkey. Sign out, then sign in again with one.");
            }

            // Taken out of the list as it is now, so a passkey added meanwhile (another window or broker) stays; and only the
            // one checked above, not one added again under the same ID since.
            IReadOnlyList<Passkey> rest;
            try
            {
                if (await passkeys.RemoveAsync(caller, removed, cancellationToken) is not { } left)
                {
                    return BrokerResponse.Fail(request.Id, PasskeyErrorCodes.Unavailable, Passkeys.UnavailableMessage);
                }

                rest = left;
            }
            catch (PasskeyChangedException)
            {
                return passkeys.Refuse(request, "remove", caller.Session.Account.SamAccountName, "the passkey changed since it was checked",
                    PasskeyErrorCodes.NotAccepted, "That passkey changed meanwhile. Refresh the page and try again.");
            }

            var account = caller.Session.Account;
            LogRemoved(logger, account.SamAccountName, removed.Name);
            notices.ByOwner(SecurityEvent.PasskeyRemoved, account, request);
            return BrokerResponse.Ok(request.Id, Passkeys.Status(caller, rest));
        }
        finally
        {
            passkeys.Gate.Release();
        }
    }

    [LoggerMessage(EventId = 7801, Level = LogLevel.Information, Message = "{Account} removed the passkey \"{Name}\".")]
    private static partial void LogRemoved(ILogger logger, string account, string name);
}
