using System.DirectoryServices.Protocols;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Profile;

namespace Ship.Broker;

// Writing to a user's own entry: as the user through S4U, or as the broker when Ship.Broker.Core's ProfileWriter
// decided the attribute is on the broker-writable allow-list. The decisions live there; this only performs the write.
internal sealed partial class ActiveDirectory : IProfileDirectory
{
    public Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(
        DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var request = new ModifyRequest(account.DistinguishedName, [.. changes.Select(ToModification)]);
            if (writeAs == WriteAs.Broker)
            {
                return Modify(account, request);
            }

            using var identity = new WindowsIdentity($"{account.SamAccountName}@{_dnsDomain}");
            return WindowsIdentity.RunImpersonated(identity.AccessToken, () => Modify(account, request));
        }, cancellationToken);

    private DirectoryWriteOutcome Modify(DirectoryAccount account, ModifyRequest request)
    {
        using var connection = Open();
        try
        {
            connection.SendRequest(request);
            return DirectoryWriteOutcome.Written;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.InsufficientAccessRights)
        {
            return DirectoryWriteOutcome.InsufficientRights;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is
            ResultCode.ConstraintViolation or ResultCode.InvalidAttributeSyntax or ResultCode.AdminLimitExceeded or ResultCode.UnwillingToPerform)
        {
            LogWriteRefused(_logger, account.SamAccountName, ex.Response.ResultCode, ex.Response.ErrorMessage);
            return DirectoryWriteOutcome.Refused;
        }
    }

    // Replace with no values removes the attribute, and succeeds when it wasn't set.
    private static DirectoryAttributeModification ToModification(AttributeChange change)
    {
        var modification = new DirectoryAttributeModification { Name = change.Attribute, Operation = DirectoryAttributeOperation.Replace };
        if (change.Binary is { } bytes)
        {
            modification.Add(bytes);
        }
        else if (change.Text is { } text)
        {
            modification.Add(text);
        }

        return modification;
    }

    [LoggerMessage(EventId = 5010, Level = LogLevel.Warning, Message = "The directory refused a profile change for {Account}: {ResultCode} ({Reason}).")]
    private static partial void LogWriteRefused(ILogger logger, string account, ResultCode resultCode, string reason);
}
