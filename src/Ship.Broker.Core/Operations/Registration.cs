using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Registration;
using Ship.Channel;
using Ship.Core.Naming;
using Ship.Core.Registration;

namespace Ship.Broker.Core.Operations;

/// <summary><see cref="RegistrationOperations.GetSettings"/>: lets the portal show or hide the registration form.</summary>
public sealed class RegistrationSettingsOperation(IOptions<RegistrationPolicy> policy) : IBrokerOperation
{
    public string Name => RegistrationOperations.GetSettings;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        var settings = policy.Value;
        var result = settings.IsAvailable
            ? new RegistrationSettings(true, settings.NormalizedUpnSuffix, settings.RequireApproval)
            : new RegistrationSettings(false, null, false);
        return Task.FromResult(BrokerResponse.Ok(request.Id, result));
    }
}

/// <summary>
/// <see cref="RegistrationOperations.Register"/>: creates a new user for an anonymous registrant. The request supplies only
/// personal details and a password. The broker generates every name, creates the account in the configured OU only,
/// and removes it again if any later step fails.
/// </summary>
public sealed partial class RegistrationCreateOperation(
    IRegistrationDirectory directory,
    IOptions<RegistrationPolicy> policy,
    RegistrationThrottle throttle,
    ILogger<RegistrationCreateOperation> logger) : IBrokerOperation, IDisposable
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

        var settings = policy.Value;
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

        if (!throttle.TryReserve(settings.MaxPerHour))
        {
            LogRefused(logger, $"more than {settings.MaxPerHour} registrations in the last hour");
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.RateLimited, "Too many accounts were created recently. Try again in an hour.");
        }

        var container = settings.CreateIn!.Trim();
        var country = RegistrationForm.FindCountry(input.Country)!;
        var generator = new AccountNameGenerator(suffix);
        await _serial.WaitAsync(cancellationToken);
        try
        {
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
                    LogCreateFailed(logger, ex, names.SamAccountName, container);
                    return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, FailedMessage);
                }

                if (created)
                {
                    return await FinishAsync(request, user, input.Password, settings.RequireApproval);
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

    public void Dispose() => _serial.Dispose();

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
