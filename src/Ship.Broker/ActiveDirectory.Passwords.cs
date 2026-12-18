using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Broker;

// Sign-in and passwords. Checking and changing a password go through the Windows logon and NetUserChangePassword APIs,
// which take the user's own password as proof; reading the domain's password rules runs as the broker.
internal sealed partial class ActiveDirectory
{
    public Task<PasswordCheckOutcome> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (NativeMethods.LogonUser(account.SamAccountName, _dnsDomain, password, NativeMethods.LogonNetwork, NativeMethods.ProviderDefault, out var token))
            {
                token.Dispose();
                return PasswordCheckOutcome.Valid;
            }

            var error = Marshal.GetLastPInvokeError();
            token.Dispose();
            switch (error)
            {
                case NativeMethods.ErrorPasswordMustChange or NativeMethods.ErrorPasswordExpired:
                    return PasswordCheckOutcome.ChangeRequired;
                case NativeMethods.ErrorLogonFailure:
                    return PasswordCheckOutcome.Invalid;
                default:
                    // Disabled, locked out, logon hours and so on. The user gets the generic message; the admin gets the reason.
                    LogSignInRefused(_logger, account.SamAccountName, error, new Win32Exception(error).Message);
                    return PasswordCheckOutcome.Invalid;
            }
        }, cancellationToken);

    public async Task<PasswordChangeOutcome> ChangePasswordAsync(
        DirectoryAccount account, string currentPassword, string newPassword, Func<CancellationToken, Task<bool>>? beforeChange, CancellationToken cancellationToken)
    {
        // Proven with a logon first (an expired or must-change password still proves it, and Windows has no grace logins).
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

        return await Task.Run(() =>
        {
            // The same call Ctrl+Alt+Del uses: checks the current password, applies the domain's rules, and works for
            // expired or must-change passwords. A null server means this DC.
            var result = NativeMethods.NetUserChangePassword(null, account.SamAccountName, currentPassword, newPassword);
            switch (result)
            {
                case 0:
                    return PasswordChangeOutcome.Changed;
                case NativeMethods.NerrPasswordTooShort:
                    return PasswordChangeOutcome.Rejected;
                case NativeMethods.ErrorInvalidPassword or NativeMethods.ErrorLogonFailure or NativeMethods.NerrUserNotFound:
                    return PasswordChangeOutcome.WrongCurrentPassword;
                case NativeMethods.ErrorAccessDenied:
                    return PasswordChangeOutcome.Denied;
                default:
                    LogPasswordChangeRefused(_logger, account.SamAccountName, result, new Win32Exception(result).Message);
                    return PasswordChangeOutcome.WrongCurrentPassword;
            }
        }, cancellationToken);
    }

    public Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                _baseDn.Value, "(objectClass=*)", SearchScope.Base, "minPwdLength", "pwdProperties", "pwdHistoryLength", "minPwdAge", "maxPwdAge"));
            var entry = response.Entries[0];
            int Number(string name) => int.TryParse(Text(entry, name), CultureInfo.InvariantCulture, out var value) ? value : 0;
            // Ages are stored as negative 100 ns intervals; the most negative value means "never".
            TimeSpan? Age(string name) =>
                long.TryParse(Text(entry, name), CultureInfo.InvariantCulture, out var ticks) && ticks != long.MinValue && ticks != 0
                    ? TimeSpan.FromTicks(Math.Abs(ticks))
                    : null;
            const int complexityFlag = 0x1;
            return new PasswordPolicy(
                Number("minPwdLength"),
                (Number("pwdProperties") & complexityFlag) != 0,
                Number("pwdHistoryLength"),
                Age("minPwdAge") ?? TimeSpan.Zero,
                Age("maxPwdAge"));
        }), cancellationToken);

    [LoggerMessage(EventId = 1004, Level = LogLevel.Warning, Message = "Windows refused the sign-in for {Account}: error {Error} ({Reason}).")]
    private static partial void LogSignInRefused(ILogger logger, string account, int error, string reason);

    [LoggerMessage(EventId = 1007, Level = LogLevel.Warning, Message = "Windows refused the password change for {Account}: error {Error} ({Reason}).")]
    private static partial void LogPasswordChangeRefused(ILogger logger, string account, int error, string reason);

    private static partial class NativeMethods
    {
        public const int LogonNetwork = 3;
        public const int ProviderDefault = 0;
        public const int ErrorAccessDenied = 5;
        public const int ErrorInvalidPassword = 86;
        public const int ErrorLogonFailure = 1326;
        public const int ErrorPasswordExpired = 1330;
        public const int ErrorPasswordMustChange = 1907;
        public const int NerrUserNotFound = 2221;
        public const int NerrPasswordTooShort = 2245;

        [LibraryImport("advapi32.dll", EntryPoint = "LogonUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool LogonUser(string userName, string domain, string password, int logonType, int logonProvider, out SafeAccessTokenHandle token);

        [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial int NetUserChangePassword(string? domainName, string userName, string oldPassword, string newPassword);
    }
}
