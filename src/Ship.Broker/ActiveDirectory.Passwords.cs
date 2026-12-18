using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Broker;

// Password changes and the domain's password policy.
internal sealed partial class ActiveDirectory
{
    public Task<PasswordChangeOutcome> ChangePasswordAsync(DirectoryAccount account, string currentPassword, string newPassword, CancellationToken cancellationToken) =>
        Task.Run(() =>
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
                    LogPasswordChangeFailed(_logger, account.SamAccountName, result, new System.ComponentModel.Win32Exception(result).Message);
                    return PasswordChangeOutcome.WrongCurrentPassword;
            }
        }, cancellationToken);

    public Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var connection = Open();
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
        }, cancellationToken);

    [LoggerMessage(EventId = 1007, Level = LogLevel.Warning, Message = "Windows refused the password change for {Account}: error {Error} ({Reason}).")]
    private static partial void LogPasswordChangeFailed(ILogger logger, string account, int error, string reason);

    private static partial class NativeMethods
    {
        public const int ErrorAccessDenied = 5;
        public const int ErrorInvalidPassword = 86;
        public const int NerrUserNotFound = 2221;
        public const int NerrPasswordTooShort = 2245;

        [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial int NetUserChangePassword(string? domainName, string userName, string oldPassword, string newPassword);
    }
}
