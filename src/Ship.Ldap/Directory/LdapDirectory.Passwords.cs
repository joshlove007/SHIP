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
        if (string.IsNullOrEmpty(password) || IsServiceAccount(account))
        {
            return PasswordCheckOutcome.Invalid;
        }

        PasswordPolicyResponse? bindPolicy;
        try
        {
            using var session = await _connector.OpenAsUserAsync(account.DistinguishedName, password, cancellationToken);
            bindPolicy = session.BindPolicy;
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.InvalidCredentials && !_ad && ex.BindPolicy is { Error: PasswordPolicyResponse.PasswordExpired })
        {
            // OpenLDAP's ppolicy: the password was right but has expired, and no grace logins are left, so the change
            // (which binds with it too) would be refused the same way.
            return PasswordCheckOutcome.ExpiredNoChange;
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

        if (_ad)
        {
            return PasswordCheckOutcome.Valid;
        }

        // OpenLDAP's ppolicy lets a user bind on a grace login after the password expired, or after an admin reset (which
        // means "change it first"); the password policy control says so. SHIP signs in neither, and checks the expiry
        // itself too (pwdChangedTime plus the policy's pwdMaxAge), in case the server didn't send the control.
        // That bind took the last grace login: the change would need another one, so it can't be made with this password.
        // (Changing it here, on this connection, would need the new password, which a sign-in doesn't have.)
        if (bindPolicy is { GraceAuthNsRemaining: <= 0 })
        {
            return PasswordCheckOutcome.ExpiredNoChange;
        }

        if (bindPolicy is { MustChange: true })
        {
            return PasswordCheckOutcome.ChangeRequired;
        }

        return await AsServiceAccount(async session =>
            await ReadAsync(session, account.DistinguishedName, "(objectClass=*)", ["pwdReset", "pwdChangedTime", "pwdPolicySubentry"], cancellationToken) is not { } entry ||
            await PasswordStateAsync(session, entry, cancellationToken) is var state && (state.MustChange || state.Expires <= _time.GetUtcNow())
                ? PasswordCheckOutcome.ChangeRequired
                : PasswordCheckOutcome.Valid, cancellationToken);
    }

    public async Task<PasswordChangeOutcome> ChangePasswordAsync(
        DirectoryAccount account, string currentPassword, string newPassword, Func<CancellationToken, Task<bool>>? beforeChange, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(currentPassword) || IsServiceAccount(account))
        {
            return PasswordChangeOutcome.WrongCurrentPassword;
        }

        try
        {
            if (_ad)
            {
                // Proven with a bind first (Active Directory has no grace logins; an expired or must-change password still
                // proves it). The change form works for expired and must-change passwords too, and needs only the "Change
                // Password" right every user has on their own account, so the service account can send it.
                if (beforeChange is not null)
                {
                    if (await CheckPasswordAsync(account, currentPassword, cancellationToken) == PasswordCheckOutcome.Invalid)
                    {
                        return PasswordChangeOutcome.WrongCurrentPassword;
                    }

                    if (!await beforeChange(cancellationToken))
                    {
                        return PasswordChangeOutcome.Stopped;
                    }
                }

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
                // One bind proves the current password and makes the change: with ppolicy each bind on an expired password
                // uses up a grace login, so the check before the change runs on this same session.
                using var session = await _connector.OpenAsUserAsync(account.DistinguishedName, currentPassword, cancellationToken);
                if (beforeChange is not null && !await beforeChange(cancellationToken))
                {
                    return PasswordChangeOutcome.Stopped;
                }

                await session.PasswordModifyAsync(account.DistinguishedName, currentPassword, newPassword, cancellationToken);
            }

            return PasswordChangeOutcome.Changed;
        }
        catch (LdapResultException ex) when (!_ad && ex.ResultCode == LdapResultCodes.InvalidCredentials && ex.BindPolicy is { Error: PasswordPolicyResponse.PasswordExpired })
        {
            // Right, but expired with no grace logins left: the change can't bind with it. Not a wrong password.
            return PasswordChangeOutcome.ExpiredNoChange;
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

            var policy = await ReadPasswordPolicyAsync(session, userPolicyDn: null, cancellationToken) ?? OpenLdapPasswordPolicy.None;
            return new PasswordPolicy(policy.MinimumLength, false, policy.History, policy.MinimumAge, policy.MaximumAge);
        }, cancellationToken);

    /// <summary>OpenLDAP: a ppolicy entry's rules. <see cref="MaximumAge"/> null: passwords don't expire under it.</summary>
    private sealed record OpenLdapPasswordPolicy(int MinimumLength, int History, TimeSpan MinimumAge, TimeSpan? MaximumAge)
    {
        public static OpenLdapPasswordPolicy None { get; } = new(0, 0, TimeSpan.Zero, null);
    }

    /// <summary>
    /// OpenLDAP: the ppolicy entry that applies, the user's own (<paramref name="userPolicyDn"/>, their pwdPolicySubentry)
    /// or else the default named in the settings (<c>PasswordPolicyDn</c>). Null when there's none to read, or the one that
    /// applies can't be read: the rules (and whether passwords expire) are then unknown.
    /// </summary>
    private async Task<OpenLdapPasswordPolicy?> ReadPasswordPolicyAsync(ILdapSession session, string? userPolicyDn, CancellationToken cancellationToken)
    {
        // A user's own policy that can't be read isn't replaced by the default, which may be laxer.
        var dn = userPolicyDn is { Length: > 0 } own ? own : _settings.PasswordPolicyDn;
        if (dn is not { Length: > 0 } || !LdapConnectionSettings.IsDistinguishedName(dn) ||
            await ReadAsync(session, dn, "(objectClass=*)", ["pwdMinLength", "pwdInHistory", "pwdMinAge", "pwdMaxAge"], cancellationToken) is not { } entry)
        {
            return null;
        }

        // pwdMaxAge decides expiry: one that's written but isn't a number leaves it unknown, not "never".
        if (entry.Text("pwdMaxAge") is { } maxAge && !int.TryParse(maxAge, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            return null;
        }

        int Number(string name) => int.TryParse(entry.Text(name), CultureInfo.InvariantCulture, out var value) && value > 0 ? value : 0;
        return new OpenLdapPasswordPolicy(
            Number("pwdMinLength"), Number("pwdInHistory"), TimeSpan.FromSeconds(Number("pwdMinAge")), Number("pwdMaxAge") is > 0 and var max ? TimeSpan.FromSeconds(max) : null);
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
