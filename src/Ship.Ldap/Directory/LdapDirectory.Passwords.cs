using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// Sign-in and passwords. A password is checked by binding as the user, so the directory's own rules (lockout, disabled,
// expiry) apply. Changing one needs the current password: Active Directory gets the change form of unicodePwd (delete the
// old value, add the new), which checks the old password and the domain's rules; OpenLDAP gets the Password Modify
// operation on the user's own connection.
internal sealed partial class LdapDirectory
{
    private const string ErrorPasswordRestriction = "0000052D";
    private const string ErrorInvalidPassword = "00000056";

    public async Task<PasswordCheckOutcome> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(password) || IsServiceAccount(account.DistinguishedName))
        {
            return PasswordCheckOutcome.Invalid;
        }

        try
        {
            using (await _connector.OpenAsUserAsync(account.DistinguishedName, password, cancellationToken))
            {
            }
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InvalidCredentials)
        {
            // Active Directory and Samba say why in "data NNN": 52e wrong password, 532 expired, 773 must change.
            switch (_ad ? BindDataCode(ex.DiagnosticMessage) : null)
            {
                case "532" or "773":
                    return PasswordCheckOutcome.ChangeRequired;
                case null or "52e":
                    return PasswordCheckOutcome.Invalid;
                case var code:
                    // Disabled, locked out, logon hours and so on. The user gets the generic message; the admin gets the reason.
                    LogSignInRefused(_logger, account.SamAccountName, ex.ResultCode, $"data {code}");
                    return PasswordCheckOutcome.Invalid;
            }
        }
        catch (LdapResultException ex)
        {
            // Answered like a wrong password, so an error looks no different from a refusal to whoever is signing in.
            LogSignInRefused(_logger, account.SamAccountName, ex.ResultCode, ex.DiagnosticMessage);
            return PasswordCheckOutcome.Invalid;
        }

        // OpenLDAP lets a user bind after an admin reset; ppolicy marks it with pwdReset, which means "change it first".
        return !_ad && await AsServiceAccount(async session =>
            await ReadAsync(session, account.DistinguishedName, "(objectClass=*)", ["pwdReset"], cancellationToken) is { } entry &&
            string.Equals(entry.Text("pwdReset"), "TRUE", StringComparison.OrdinalIgnoreCase), cancellationToken)
            ? PasswordCheckOutcome.ChangeRequired
            : PasswordCheckOutcome.Valid;
    }

    public async Task<PasswordChangeOutcome> ChangePasswordAsync(DirectoryAccount account, string currentPassword, string newPassword, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(currentPassword) || IsServiceAccount(account.DistinguishedName))
        {
            return PasswordChangeOutcome.WrongCurrentPassword;
        }

        try
        {
            if (_ad)
            {
                // The change form works for expired and must-change passwords too, and needs only the "Change Password"
                // right every user has on their own account, so the service account can send it.
                var current = UnicodePwd(currentPassword);
                var replacement = UnicodePwd(newPassword);
                try
                {
                    await AsServiceAccount(session => session.ModifyAsync(account.DistinguishedName,
                    [
                        new LdapModification(LdapModificationKind.Delete, "unicodePwd", [current]),
                        new LdapModification(LdapModificationKind.Add, "unicodePwd", [replacement]),
                    ], null, cancellationToken), cancellationToken);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(current);
                    CryptographicOperations.ZeroMemory(replacement);
                }
            }
            else
            {
                using var session = await _connector.OpenAsUserAsync(account.DistinguishedName, currentPassword, cancellationToken);
                await session.PasswordModifyAsync(account.DistinguishedName, currentPassword, newPassword, cancellationToken);
            }

            return PasswordChangeOutcome.Changed;
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InvalidCredentials ||
            (ex.ResultCode == LdapResultCodes.ConstraintViolation && ex.Mentions(ErrorInvalidPassword)))
        {
            return PasswordChangeOutcome.WrongCurrentPassword;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.ConstraintViolation or LdapResultCodes.UnwillingToPerform &&
            (!_ad || ex.Mentions(ErrorPasswordRestriction)))
        {
            return PasswordChangeOutcome.Rejected;
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InsufficientAccessRights)
        {
            return PasswordChangeOutcome.Denied;
        }
        catch (LdapResultException ex)
        {
            LogPasswordChangeRefused(_logger, account.SamAccountName, ex.ResultCode, ex.DiagnosticMessage);
            return PasswordChangeOutcome.WrongCurrentPassword;
        }
    }

    public Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            if (_ad)
            {
                var entry = await ReadAsync(session, BaseDn, "(objectClass=*)", ["minPwdLength", "pwdProperties", "pwdHistoryLength", "minPwdAge", "maxPwdAge"], cancellationToken)
                    ?? throw new InvalidOperationException("The base DN can't be read.");
                int Number(string name) => int.TryParse(entry.Text(name), CultureInfo.InvariantCulture, out var value) ? value : 0;
                // Ages are stored as negative 100 ns intervals; the most negative value means "never".
                TimeSpan? Age(string name) =>
                    long.TryParse(entry.Text(name), CultureInfo.InvariantCulture, out var ticks) && ticks != long.MinValue && ticks != 0
                        ? TimeSpan.FromTicks(Math.Abs(ticks))
                        : null;
                const int complexityFlag = 0x1;
                return new PasswordPolicy(Number("minPwdLength"), (Number("pwdProperties") & complexityFlag) != 0, Number("pwdHistoryLength"), Age("minPwdAge") ?? TimeSpan.Zero, Age("maxPwdAge"));
            }

            var policy = await ReadPasswordPolicyAsync(session, cancellationToken);
            return new PasswordPolicy(policy.MinimumLength, false, policy.History, policy.MinimumAge, policy.MaximumAge);
        }, cancellationToken);

    /// <summary>OpenLDAP: the ppolicy entry named in the settings, or no rules when there is none (or it can't be read).</summary>
    private async Task<(int MinimumLength, int History, TimeSpan MinimumAge, TimeSpan? MaximumAge)> ReadPasswordPolicyAsync(ILdapSession session, CancellationToken cancellationToken)
    {
        if (_settings.PasswordPolicyDn is not { Length: > 0 } dn ||
            await ReadAsync(session, dn, "(objectClass=*)", ["pwdMinLength", "pwdInHistory", "pwdMinAge", "pwdMaxAge"], cancellationToken) is not { } entry)
        {
            return (0, 0, TimeSpan.Zero, null);
        }

        int Number(string name) => int.TryParse(entry.Text(name), CultureInfo.InvariantCulture, out var value) && value > 0 ? value : 0;
        return (Number("pwdMinLength"), Number("pwdInHistory"), TimeSpan.FromSeconds(Number("pwdMinAge")), Number("pwdMaxAge") is > 0 and var max ? TimeSpan.FromSeconds(max) : null);
    }

    /// <summary>The "data NNN" code in an Active Directory or Samba bind error, or null when there is none.</summary>
    internal static string? BindDataCode(string message) =>
        DataCode().Match(message) is { Success: true } match ? match.Groups[1].Value.ToLowerInvariant() : null;

    [GeneratedRegex(@"\bdata ([0-9a-fA-F]{1,8})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DataCode();

    [LoggerMessage(EventId = 3204, Level = LogLevel.Warning, Message = "The directory refused the sign-in for {Account}: result {Result} ({Reason}).")]
    private static partial void LogSignInRefused(ILogger logger, string account, int result, string reason);

    [LoggerMessage(EventId = 3205, Level = LogLevel.Warning, Message = "The directory refused the password change for {Account}: result {Result} ({Reason}).")]
    private static partial void LogPasswordChangeRefused(ILogger logger, string account, int result, string reason);
}
