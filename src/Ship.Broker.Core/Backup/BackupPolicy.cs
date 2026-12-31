using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Backup;

/// <summary>Encrypted backups of what the broker keeps (the <c>Backup</c> section of policy.json). Off until a public key is set.</summary>
[SettingsSection("Backup", Description = "Encrypted backups of SHIP's settings and keys, kept on the broker's own computer. Only the private key you keep elsewhere can open them, and restoring is a command run there.", Order = 25)]
public sealed class BackupPolicy : IValidatableObject
{
    public const string SectionName = "Backup";

    [Display(Name = "Public key", Description = "The public half (PEM) of an RSA key of at least 3072 bits. Make the pair on your own computer and keep the private half offline: without it a backup can't be opened, and SHIP never needs it until you restore.", GroupName = "Encryption", Order = 10)]
    [SettingEditor(SettingEditor.MultilineText)]
    [MaxLength(4000)]
    public string? PublicKey { get; set; }

    [Display(Name = "Folder", Description = "A folder on a local disk of the broker's computer (not a network share), which you make there first and the broker writes to with its own rights. System folders aren't allowed. Leave empty for the backups folder next to the broker's other files. Copy the files elsewhere too: a backup on the same disk doesn't survive losing it.", GroupName = "Where", Order = 20)]
    [MaxLength(260)]
    public string? Folder { get; set; }

    [Display(Name = "Backups to keep", Description = "Older ones are deleted after each new backup.", GroupName = "Where", Order = 30)]
    [Range(1, 365)]
    public int Keep { get; set; } = 14;

    [Display(Name = "Back up on a schedule", GroupName = "Schedule", Order = 40)]
    public bool ScheduleEnabled { get; set; }

    [Display(Name = "Time of day", Description = "As hours:minutes (24-hour clock) in the time zone of the broker's computer. A container usually runs on UTC.", GroupName = "Schedule", Order = 50)]
    [Required]
    [RegularExpression(@"^([01][0-9]|2[0-3]):[0-5][0-9]$", ErrorMessage = "Use hours:minutes on a 24-hour clock, for example 02:30.")]
    public string RunTime { get; set; } = "02:30";

    [Display(Name = "Every (days)", GroupName = "Schedule", Order = 60)]
    [Range(1, 90)]
    public int EveryDays { get; set; } = 1;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(PublicKey))
        {
            if (BackupArchive.CheckPublicKey(PublicKey) is { } problem)
            {
                yield return new ValidationResult(problem, [nameof(PublicKey)]);
            }
        }
        else if (ScheduleEnabled)
        {
            yield return new ValidationResult("A schedule needs a public key.", [nameof(PublicKey)]);
        }

        if (!string.IsNullOrWhiteSpace(Folder))
        {
            if (!LocalFilePath.IsLocal(Folder))
            {
                yield return new ValidationResult("Use a full path on a local drive of the broker's computer. Network paths aren't allowed.", [nameof(Folder)]);
            }
            else if (IsSystemFolder(Folder.Trim()))
            {
                yield return new ValidationResult("That's a folder of the operating system. Make a folder for backups somewhere else.", [nameof(Folder)]);
            }
        }
    }

    /// <summary><paramref name="folder"/> with every symbolic link or junction on the way replaced by where it leads.</summary>
    /// <exception cref="IOException">The links go round in a circle.</exception>
    internal static string FollowLinks(string folder, int depth = 0)
    {
        var full = Path.GetFullPath(folder);
        var current = Path.GetPathRoot(full)!;
        foreach (var part in full[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            var info = new DirectoryInfo(current);
            if (info.LinkTarget is not null && info.ResolveLinkTarget(returnFinalTarget: true) is { } target)
            {
                current = depth < 16 ? FollowLinks(target.FullName, depth + 1) : throw new IOException("The folder has too many links in it.");
            }
        }

        return current;
    }

    /// <summary>Whether <paramref name="folder"/> is a drive's or the file system's root, or belongs to the operating system.</summary>
    internal static bool IsSystemFolder(string folder)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        if (string.Equals(full, Path.TrimEndingDirectorySeparator(Path.GetPathRoot(full) ?? string.Empty), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string[] system = OperatingSystem.IsWindows()
            ? [Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)]
            : ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var/run"];
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return system.Any(parent => parent.Length > 0 && (string.Equals(full, parent, comparison) || full.StartsWith(parent + Path.DirectorySeparatorChar, comparison)));
    }
}
