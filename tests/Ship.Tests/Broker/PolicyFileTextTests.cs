using Ship.Broker.Core.Settings;

namespace Ship.Tests.Broker;

public class PolicyFileTextTests
{
    [Fact]
    public void Only_a_missing_policy_file_counts_as_no_policy()
    {
        using var folder = new TempDirectory();

        Assert.Null(PolicyFileText.ReadIfPresent(Path.Combine(folder.Path, "policy.json")));
        Assert.Null(PolicyFileText.ReadIfPresent(Path.Combine(folder.Path, "missing", "policy.json")));
    }

    [Fact]
    public void A_policy_file_that_is_there_but_cant_be_read_throws_instead_of_reading_as_missing()
    {
        // A folder where the file should be can't be read as a file, like a file the broker has no access to.
        using var folder = new TempDirectory();
        var notAFile = Directory.CreateDirectory(Path.Combine(folder.Path, "policy.json")).FullName;

        var error = Record.Exception(() => PolicyFileText.ReadIfPresent(notAFile));

        Assert.True(error is IOException or UnauthorizedAccessException, error?.ToString() ?? "nothing was thrown");
        if (OperatingSystem.IsWindows())
        {
            // Another program holding the file open without sharing it.
            var held = Path.Combine(folder.Path, "held.json");
            File.WriteAllText(held, "{}");
            using var stream = new FileStream(held, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Assert.Throws<IOException>(() => PolicyFileText.ReadIfPresent(held));
        }
    }
}