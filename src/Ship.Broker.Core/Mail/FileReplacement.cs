using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// Puts a finished temporary file in place of another in one step, even while the old one is open for reading. Windows'
/// usual replace (MoveFileEx) is refused while anyone has the target open; a rename with POSIX semantics isn't, as long as
/// readers opened it with <see cref="FileShare.Delete"/> (they keep reading the old content). Elsewhere rename() already
/// behaves that way.
/// </summary>
internal static partial class FileReplacement
{
    private const uint Delete = 0x00010000;
    private const uint Synchronize = 0x00100000;
    private const uint ShareAll = 0x7;
    private const uint OpenExisting = 3;
    private const int FileRenameInfoEx = 22;
    private const int ReplaceIfExists = 0x1;
    private const int PosixSemantics = 0x2;

    public static void Replace(string source, string destination)
    {
        if (OperatingSystem.IsWindows() && TryPosixRename(Path.GetFullPath(source), Path.GetFullPath(destination)))
        {
            return;
        }

        // Elsewhere rename() replaces atomically; on Windows file systems without POSIX renames (FAT, some shares), the usual replace.
        File.Move(source, destination, overwrite: true);
    }

    private static bool TryPosixRename(string source, string destination)
    {
        using var handle = CreateFile(source, Delete | Synchronize, ShareAll, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            throw new IOException($"Couldn't open {source}.", new Win32Exception(Marshal.GetLastPInvokeError()));
        }

        // FILE_RENAME_INFO: Flags (4 bytes, padded to 8), RootDirectory (a handle), FileNameLength (bytes), FileName (UTF-16).
        var nameOffset = (2 * IntPtr.Size) + sizeof(int);
        var nameBytes = destination.Length * sizeof(char);
        var size = nameOffset + nameBytes + sizeof(char);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.Copy(new byte[size], 0, buffer, size);
            Marshal.WriteInt32(buffer, 0, ReplaceIfExists | PosixSemantics);
            Marshal.WriteIntPtr(buffer, IntPtr.Size, IntPtr.Zero);
            Marshal.WriteInt32(buffer, 2 * IntPtr.Size, nameBytes);
            Marshal.Copy(destination.ToCharArray(), 0, buffer + nameOffset, destination.Length);
            if (SetFileInformationByHandle(handle, FileRenameInfoEx, buffer, (uint)size))
            {
                return true;
            }

            var error = Marshal.GetLastPInvokeError();
            // ERROR_INVALID_PARAMETER / ERROR_NOT_SUPPORTED / ERROR_INVALID_FUNCTION: no POSIX renames here.
            return error is 87 or 50 or 1
                ? false
                : throw new IOException($"Couldn't replace {destination}.", new Win32Exception(error));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(string fileName, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, IntPtr information, uint size);
}
