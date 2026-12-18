using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Broker;

// LAPS and BitLocker: their attributes are read and written through IAdminObjectDirectory, as the admin. This file only
// decrypts encrypted Windows LAPS passwords, with DPAPI-NG (NCryptUnprotectSecret) while impersonating the admin through
// S4U, so Windows only decrypts for someone the LAPS policy names as an authorized decryptor. The key comes from the
// domain's Key Distribution Service on this DC; nothing about it is stored by SHIP.
internal sealed partial class ActiveDirectory : IAdminSecretsDirectory
{
    private const uint MaxPlaintextLength = 64 * 1024;

    public Task<LapsDecryption> DecryptLapsPasswordAsync(DirectoryAccount admin, byte[] protectedBlob, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var identity = S4UIdentity(admin);
            return WindowsIdentity.RunImpersonated(identity.AccessToken, () => Unprotect(admin, protectedBlob));
        }, cancellationToken);

    private unsafe LapsDecryption Unprotect(DirectoryAccount admin, byte[] protectedBlob)
    {
        nint data = 0;
        uint length = 0;
        int status;
        fixed (byte* blob = protectedBlob)
        {
            status = NativeMethods.NCryptUnprotectSecret(0, NativeMethods.NcryptSilentFlag, blob, (uint)protectedBlob.Length, 0, 0, out data, out length);
        }

        if (status != 0 || data == 0)
        {
            LogLapsDecryptRefused(_logger, admin.SamAccountName, "error 0x" + status.ToString("X8", CultureInfo.InvariantCulture));
            return new LapsDecryption(LapsDecryptOutcome.Refused);
        }

        try
        {
            if (length > MaxPlaintextLength)
            {
                LogLapsDecryptRefused(_logger, admin.SamAccountName, "the decrypted value is far longer than a LAPS password");
                return new LapsDecryption(LapsDecryptOutcome.Refused);
            }

            var plaintext = new byte[length];
            Marshal.Copy(data, plaintext, 0, (int)length);
            return new LapsDecryption(LapsDecryptOutcome.Done, plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(new Span<byte>((void*)data, (int)length));
            NativeMethods.LocalFree(data);
        }
    }

    [LoggerMessage(EventId = 7304, Level = LogLevel.Warning, Message = "Windows didn't decrypt an encrypted LAPS password for admin {Admin}: {Reason}. The admin may not be an authorized decryptor in the LAPS policy, or the domain's key couldn't be reached.")]
    private static partial void LogLapsDecryptRefused(ILogger logger, string admin, string reason);

    private static partial class NativeMethods
    {
        public const uint NcryptSilentFlag = 0x40;

        // NCRYPT_DESCRIPTOR_HANDLE* (not wanted, so null), flags, the blob, NCRYPT_ALLOC_PARA* (null: LocalAlloc), HWND, and the plaintext.
        [LibraryImport("ncrypt.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static unsafe partial int NCryptUnprotectSecret(nint descriptor, uint flags, byte* protectedBlob, uint protectedBlobLength, nint memoryParameters, nint window, out nint data, out uint dataLength);

        [LibraryImport("kernel32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial nint LocalFree(nint memory);
    }
}
