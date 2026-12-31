using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;
using Ship.Core.Naming;
using Ship.Core.Registration;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// <see cref="RegistrationOperations.Register"/>: creates a new user for an anonymous registrant. The request supplies only
/// personal details and a password. The broker generates every name, creates the account in the configured OU only,
/// and removes it again if any later step fails. When <see cref="RegistrationPolicy.VerifyRecoveryEmail"/> is required,
/// it also needs a proof from <see cref="ContactVerificationOperations.ConfirmRegistration"/> for the recovery email, which
/// is used up once the account exists.
/// </summary>
public sealed partial class RegistrationCreateOperation(
    IRegistrationDirectory directory,
    IOptionsMonitor<RegistrationPolicy> policy,
    RegistrationThrottle throttle,
    RegistrationEmailProofs proofs,
    PasswordQualityChecker quality,
    RegistrationMail mail,
    ILogger<RegistrationCreateOperation> logger) : IDirectoryWriteOperation, IDisposable
{
    /// <summary>first.last, then first.last1 ... first.last99.</summary>
    public const int MaxUniquenessIndex = 99;

    private const string FailedMessage = "Your account couldn't be created. Try again later, or ask an administrator.";

    // One registration at a time: the name check and the create must not interleave.
    private readonly SemaphoreSlim _serial = new(1, 1);

    public string Name => RegistrationOperations.Register;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RegistrationRequest>(request, out var raw))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var settings = policy.CurrentValue;
        if (!settings.Enabled || settings.ConfigurationProblem is not null)
        {
            if (settings.ConfigurationProblem is { } problem && settings.Enabled)
            {
                LogMisconfigured(logger, problem);
            }
            else
            {
                LogRefused(logger, "registration is turned off");
            }

            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.Disabled, "New accounts can't be created here. Ask an administrator.");
        }

        var input = RegistrationForm.Normalize(raw);
        var suffix = settings.NormalizedUpnSuffix;
        var invalid = RegistrationForm.Validate(input, suffix).Keys.Select(field => RegistrationForm.Labels[field]).ToList();
        if (!BrokerRequests.IsValidPassword(input.Password))
        {
            invalid.Add("Password");
        }

        if (invalid.Count > 0)
        {
            var fields = string.Join(", ", invalid);
            LogRefused(logger, $"invalid fields: {fields}");
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.InvalidFields, $"Check these fields: {fields}.");
        }

        // Before anything is created, against the names the registrant typed (and the username they'd get if it's free), so
        // the answer depends on nothing but their own input.
        var names = new AccountNameGenerator(suffix).Generate(input.GivenName, input.Initials, input.Surname, 0);
        var owner = new PasswordOwner(names.SamAccountName, names.SamAccountName, names.DisplayName, input.GivenName, input.Surname);
        var verdict = await quality.CheckAsync(input.Password, owner, "registration", cancellationToken);
        if (!verdict.IsAllowed)
        {
            LogRefused(logger, "the password breaks the password rules: " + verdict.Codes);
            return verdict.ToResponse(request);
        }

        RegistrationEmailGrant? grant = null;
        if (settings.VerifyRecoveryEmail == VerificationMode.Required &&
            (grant = proofs.Claim(input.EmailProof, input.PortalSessionId, input.RecoveryEmail)) is null)
        {
            LogRefused(logger, "the recovery email wasn't confirmed with a code");
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.EmailNotVerified,
                "Confirm your recovery email with the code we sent to it, then try again.");
        }

        BrokerResponse? response = null;
        try
        {
            return response = await CreateAsync(request, input, settings, suffix, cancellationToken);
        }
        finally
        {
            // The proof creates one account. Anything short of that (a rejected password, say) leaves it for the next try.
            if (grant is not null)
            {
                if (response?.Success == true)
                {
                    proofs.Spend(grant);
                }
                else
                {
                    proofs.Release(grant);
                }
            }
        }
    }

    public void Dispose() => _serial.Dispose();

    private async Task<BrokerResponse> CreateAsync(
        BrokerRequest request, RegistrationRequest input, RegistrationPolicy settings, string suffix, CancellationToken cancellationToken)
    {
        var container = settings.CreateIn!.Trim();
        var country = RegistrationForm.FindCountry(input.Country)!;
        var generator = new AccountNameGenerator(suffix);
        await _serial.WaitAsync(cancellationToken);
        try
        {
            if (!throttle.HasRoom(settings.MaxPerHour))
            {
                LogRefused(logger, $"more than {settings.MaxPerHour} registrations in the last hour");
                return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.RateLimited, "Too many accounts were created recently. Try again in an hour.");
            }

            for (var index = 0; index <= MaxUniquenessIndex; index++)
            {
                var names = generator.Generate(input.GivenName, input.Initials, input.Surname, index);
                if (await directory.IsNameTakenAsync(names, container, cancellationToken))
                {
                    continue;
                }

                var user = new NewDirectoryUser(
                    container,
                    names,
                    input.GivenName,
                    input.Initials,
                    input.Surname,
                    input.RecoveryEmail,
                    input.MobilePhone,
                    input.StreetAddress,
                    input.City,
                    input.State,
                    input.PostalCode,
                    country,
                    settings.RequireApproval ? RegistrationPolicy.PendingApprovalDescription : null);

                bool created;
                try
                {
                    created = await directory.CreateDisabledUserAsync(user, cancellationToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // The add may have reached AD even though no answer came back. Count it toward the hourly limit, and
                    // remove the account if it exists and carries this attempt's marker.
                    LogCreateFailed(logger, ex, names.SamAccountName, container);
                    throttle.RecordAttempt();
                    await RemoveIfCreatedAsync(user);
                    return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, FailedMessage);
                }

                if (created)
                {
                    throttle.RecordAttempt();
                    var response = await FinishAsync(request, user, input.Password, settings.RequireApproval);
                    if (response.Success)
                    {
                        throttle.Record();
                        if (settings.RequireApproval)
                        {
                            mail.Waiting();
                        }
                    }

                    return response;
                }
            }

            LogRefused(logger, $"no free username for {input.GivenName} {input.Surname}");
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.NameUnavailable,
                "There are already too many accounts with this name. Ask an administrator to create yours.");
        }
        finally
        {
            _serial.Release();
        }
    }

    /// <summary>
    /// Password, then enable. The account exists from here on, so these steps don't stop when the portal gives up, and any
    /// failure removes the account again rather than leaving half of one behind.
    /// </summary>
    private async Task<BrokerResponse> FinishAsync(BrokerRequest request, NewDirectoryUser user, string password, bool requireApproval)
    {
        var dn = user.DistinguishedName;
        var sam = user.Names.SamAccountName;
        try
        {
            if (await directory.SetInitialPasswordAsync(dn, password, CancellationToken.None) == InitialPasswordOutcome.Rejected)
            {
                await RemoveAsync(dn);
                LogPasswordRejected(logger, sam);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The domain didn't accept that password. It may be too short or too simple, or contain part of your name. Choose another one.");
            }

            if (!requireApproval)
            {
                await directory.EnableAsync(dn, CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            LogFinishFailed(logger, ex, sam);
            await RemoveAsync(dn);
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, FailedMessage);
        }

        LogRegistered(logger, sam, user.Names.DisplayName, user.Container, requireApproval ? "disabled until an administrator approves it" : "enabled");
        return BrokerResponse.Ok(request.Id, new RegistrationResult(sam, user.Names.UserPrincipalName, user.Names.DisplayName, requireApproval));
    }

    private async Task RemoveAsync(string distinguishedName)
    {
        try
        {
            await directory.DeleteAsync(distinguishedName, CancellationToken.None);
        }
        catch (Exception ex)
        {
            LogCleanupFailed(logger, ex, distinguishedName);
        }
    }

    private async Task RemoveIfCreatedAsync(NewDirectoryUser user)
    {
        try
        {
            if (await directory.DeleteIfCreatedAsync(user, CancellationToken.None))
            {
                LogOrphanRemoved(logger, user.DistinguishedName);
            }
        }
        catch (Exception ex)
        {
            LogCleanupFailed(logger, ex, user.DistinguishedName);
        }
    }

    [LoggerMessage(EventId = 4008, Level = LogLevel.Warning, Message = "Creating {DistinguishedName} had no clear answer, but the account had been created. It was removed.")]
    private static partial void LogOrphanRemoved(ILogger logger, string distinguishedName);

    [LoggerMessage(EventId = 4001, Level = LogLevel.Information, Message = "Self-registration created {Account} ({DisplayName}) in {Container}, {State}.")]
    private static partial void LogRegistered(ILogger logger, string account, string displayName, string container, string state);

    [LoggerMessage(EventId = 4002, Level = LogLevel.Warning, Message = "Self-registration refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string reason);

    [LoggerMessage(EventId = 4003, Level = LogLevel.Warning, Message = "Self-registration of {Account} refused: the domain rejected the password. The account was removed.")]
    private static partial void LogPasswordRejected(ILogger logger, string account);

    [LoggerMessage(EventId = 4004, Level = LogLevel.Error, Message = "Couldn't create {Account} in {Container}.")]
    private static partial void LogCreateFailed(ILogger logger, Exception exception, string account, string container);

    [LoggerMessage(EventId = 4005, Level = LogLevel.Error, Message = "Self-registration of {Account} failed after the account was created; removing it.")]
    private static partial void LogFinishFailed(ILogger logger, Exception exception, string account);

    [LoggerMessage(EventId = 4006, Level = LogLevel.Critical, Message = "Couldn't remove the half-created account {DistinguishedName}. Delete it by hand.")]
    private static partial void LogCleanupFailed(ILogger logger, Exception exception, string distinguishedName);

    [LoggerMessage(EventId = 4007, Level = LogLevel.Error, Message = "Self-registration is enabled in policy.json but can't be used: {Problem}.")]
    private static partial void LogMisconfigured(ILogger logger, string problem);
}
