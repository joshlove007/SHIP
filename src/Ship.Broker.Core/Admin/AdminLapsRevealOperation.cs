using System.Security.Cryptography;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminSecretOperations.RevealLaps"/>: a computer's LAPS password, read as the admin so Active Directory's
/// confidential-attribute permissions decide. An encrypted Windows LAPS password is decrypted on the domain controller as
/// the admin; then a clear-text Windows LAPS one; then legacy LAPS. Every time it's shown is audited (event 7300), and the
/// values read are cleared once the answer is built.
/// </summary>
public sealed class AdminLapsRevealOperation(AdminSecretGate secrets) : IBrokerOperation
{
    private const string Action = "show LAPS password";

    private static readonly string[] Attributes =
    [
        AdminSecretText.WindowsLapsEncryptedPassword, AdminSecretText.WindowsLapsPassword, AdminSecretText.LegacyLapsPassword,
        AdminSecretText.WindowsLapsExpiry, AdminSecretText.LegacyLapsExpiry,
    ];

    public string Name => AdminSecretOperations.RevealLaps;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, computer, refusal) = await secrets.EnterAsync(request, input.Session, target, Action, AdminSecretGate.Purpose.RevealLaps, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        // These are never read anywhere else (AdminAttributeRules.NeverRead); attributes the policy hides aren't read here either.
        var hidden = secrets.Objects.Rules.Hidden;
        var entry = await secrets.Objects.Directory.ReadAsync(admin!.Account, AdminTarget.FromGuid(computer!.Id),
            [.. Attributes.Where(name => !hidden.Contains(name))], 1, cancellationToken);
        try
        {
            var (password, encryptedRefused, damaged) = await ReadAsync(admin, entry, cancellationToken);
            if (password is not null)
            {
                secrets.LapsShown(admin, computer, password.Source);
                return BrokerResponse.Ok(request.Id, password with { Computer = computer.Id });
            }

            if (encryptedRefused)
            {
                return secrets.Refuse(request, admin, Action, computer.Label, AdminSecretErrorCodes.Encrypted,
                    "This computer's LAPS password is encrypted, and Windows didn't decrypt it for you: your account may not be one the LAPS policy lets decrypt it. " +
                    $"Get-LapsADPassword -Identity {computer.Details.Summary.Name} -AsPlainText shows it where you are allowed to.",
                    "the password is encrypted and Windows didn't decrypt it as the admin");
            }

            if (damaged)
            {
                secrets.Damaged(admin, computer, "LAPS password");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                    "The stored LAPS password isn't in the format Windows LAPS writes, so SHIP didn't show it. The broker's event log has the details.");
            }

            return secrets.Refuse(request, admin, Action, computer.Label, AdminSecretErrorCodes.NotStored,
                "No LAPS password is stored for this computer, or Active Directory doesn't let you read it.", "nothing stored, or not readable by the admin");
        }
        finally
        {
            AdminSecretGate.Clear(entry);
        }
    }

    private async Task<(AdminLapsPassword? Password, bool EncryptedRefused, bool Damaged)> ReadAsync(AdminSession admin, AdminEntry? entry, CancellationToken cancellationToken)
    {
        if (entry is null)
        {
            return (null, false, false);
        }

        var windowsExpires = AdminObjectText.FileTime(entry.Number(AdminSecretText.WindowsLapsExpiry));
        var encryptedRefused = false;
        var damaged = false;
        if (entry.Bytes(AdminSecretText.WindowsLapsEncryptedPassword) is { } encrypted)
        {
            if (AdminSecretText.LapsEncryptedBlob(encrypted) is not { } parsed)
            {
                damaged = true;
            }
            else
            {
                var (blob, updated) = parsed;
                LapsDecryption decrypted;
                try
                {
                    decrypted = await secrets.Secrets.DecryptLapsPasswordAsync(admin.Account, blob, cancellationToken);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(blob);
                }

                if (decrypted is { Outcome: LapsDecryptOutcome.Done, Plaintext: { } plaintext })
                {
                    try
                    {
                        if (AdminSecretText.ParseLapsUtf16(plaintext) is { } value)
                        {
                            return (new AdminLapsPassword(Guid.Empty, AdminLapsSource.WindowsLapsEncrypted, value.Account, value.Password, value.Updated ?? updated, windowsExpires), false, false);
                        }

                        damaged = true;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                    }
                }
                else
                {
                    encryptedRefused = true;
                }
            }
        }

        if (entry.Bytes(AdminSecretText.WindowsLapsPassword) is { } clear)
        {
            if (AdminSecretText.ParseLapsJson(clear) is { } value)
            {
                return (new AdminLapsPassword(Guid.Empty, AdminLapsSource.WindowsLaps, value.Account, value.Password, value.Updated, windowsExpires), false, false);
            }

            damaged = true;
        }

        if (entry.Bytes(AdminSecretText.LegacyLapsPassword) is { } legacy)
        {
            if (AdminSecretText.ParseLegacyLaps(legacy) is { } value)
            {
                return (new AdminLapsPassword(Guid.Empty, AdminLapsSource.Legacy, null, value.Password, null,
                    AdminObjectText.FileTime(entry.Number(AdminSecretText.LegacyLapsExpiry))), false, false);
            }

            damaged = true;
        }

        return (null, encryptedRefused, damaged);
    }
}
