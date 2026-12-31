using Microsoft.Extensions.Logging;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Operations;
using Ship.Ldap.History;

namespace Ship.Tests.Ldap;

/// <summary>The activity log file of the Linux broker and direct LDAP mode.</summary>
public sealed class FileAuditLogTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "ship-activity-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private string Current => Path.Combine(_folder, "activity.jsonl");

    private static AuditLogQuery Everything(int max = 100, long? through = null) =>
        new(Start.AddDays(-1), Start.AddDays(1), [(1000, 9999)], null, max, through);

    private static void Add(FileAuditLog log, int count, string text = "Something happened.")
    {
        for (var index = 0; index < count; index++)
        {
            log.Append(Start.AddSeconds(index), 7000 + index, AuditLogLevel.Information, $"{text} {index}");
        }
    }

    [Fact]
    public async Task Events_are_read_newest_first_and_the_chain_carries_on_after_a_restart()
    {
        Add(new FileAuditLog(_folder), 3);
        var log = new FileAuditLog(_folder);
        log.Append(Start.AddMinutes(1), 7100, AuditLogLevel.Warning, "Refused.");

        var read = await log.ReadAsync(Everything(), TestContext.Current.CancellationToken);

        Assert.Equal([4L, 3L, 2L, 1L], read.Records.Select(record => record.RecordId));
        Assert.False(read.More);
        Assert.Equal(new AuditLogCheck(1, 4, log.Verify().Head, null), log.Verify());
    }

    [Fact]
    public async Task A_search_filters_by_ids_level_time_and_record_and_says_when_there_is_more()
    {
        var log = new FileAuditLog(_folder);
        Add(log, 5);
        log.Append(Start.AddMinutes(1), 2006, AuditLogLevel.Error, "Failed.");
        var token = TestContext.Current.CancellationToken;

        var some = await log.ReadAsync(Everything(max: 2), token);
        var errors = await log.ReadAsync(Everything() with { Levels = [AuditLogLevel.Error] }, token);
        var earlier = await log.ReadAsync(Everything(through: 3), token);
        var range = await log.ReadAsync(Everything() with { Ranges = [(7001, 7002)], To = Start.AddSeconds(2) }, token);

        Assert.Equal([6L, 5L], some.Records.Select(record => record.RecordId));
        Assert.True(some.More);
        Assert.Equal(6, Assert.Single(errors.Records).RecordId);
        Assert.Equal([3L, 2L, 1L], earlier.Records.Select(record => record.RecordId));
        Assert.Equal(2, Assert.Single(range.Records).RecordId);
    }

    [Fact]
    public async Task Text_cut_or_garbled_in_the_middle_of_a_character_still_checks_out()
    {
        var log = new FileAuditLog(_folder);
        log.Append(Start, 1001, AuditLogLevel.Information, "Half a character: \ud800");
        log.Append(Start, 1001, AuditLogLevel.Information, new string('a', FileAuditLog.MaxTextLength - 1) + "\ud83d\ude00");

        var read = await log.ReadAsync(Everything(), TestContext.Current.CancellationToken);

        Assert.Null(log.Verify().Problem);
        Assert.Equal(FileAuditLog.MaxTextLength, read.Records[0].Text.Length);
    }

    [Theory]
    [InlineData("edit")]
    [InlineData("remove")]
    [InlineData("swap")]
    public void A_changed_removed_or_moved_line_is_found(string change)
    {
        var log = new FileAuditLog(_folder);
        Add(log, 4);
        var lines = File.ReadAllLines(Current).ToList();
        switch (change)
        {
            case "edit":
                lines[1] = lines[1].Replace("happened. 1", "happened. 9", StringComparison.Ordinal);
                break;
            case "remove":
                lines.RemoveAt(1);
                break;
            default:
                (lines[1], lines[2]) = (lines[2], lines[1]);
                break;
        }

        File.WriteAllLines(Current, lines);

        Assert.StartsWith("Line 2 of activity.jsonl", log.Verify().Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_line_cut_short_is_reported_and_the_next_event_still_counts()
    {
        Add(new FileAuditLog(_folder), 2);
        File.AppendAllText(Current, "{\"Id\":3,\"Ti");
        var log = new FileAuditLog(_folder);
        log.Append(Start.AddMinutes(1), 7100, AuditLogLevel.Information, "After the crash.");

        var read = await log.ReadAsync(Everything(), TestContext.Current.CancellationToken);

        Assert.Equal([3L, 2L, 1L], read.Records.Select(record => record.RecordId));
        Assert.Null(log.Verify().Problem);
        Assert.Equal("Line 3 of activity.jsonl was cut short.", log.Verify().CutShort);
    }

    [Fact]
    public void A_line_cut_short_doesnt_hide_what_was_changed_after_it()
    {
        Add(new FileAuditLog(_folder), 2);
        File.AppendAllText(Current, "{\"Id\":3,\"Ti");
        Add(new FileAuditLog(_folder), 4, "Later.");
        var lines = File.ReadAllLines(Current);
        lines[4] = lines[4].Replace("Later.", "Never.", StringComparison.Ordinal);
        lines[6] = lines[6].Replace("Later.", "Never.", StringComparison.Ordinal);
        File.WriteAllLines(Current, lines);

        var check = new FileAuditLog(_folder).Verify();

        Assert.Equal("Line 5 of activity.jsonl was changed. (2 in all, the last: Line 7 of activity.jsonl was changed.)", check.Problem);
        Assert.Equal("Line 3 of activity.jsonl was cut short.", check.CutShort);
    }

    [Fact]
    public void An_entry_replaced_by_rubbish_is_still_missing()
    {
        var log = new FileAuditLog(_folder);
        Add(log, 3);
        var lines = File.ReadAllLines(Current);
        lines[1] = "rubbish";
        File.WriteAllLines(Current, lines);

        Assert.Equal("Line 3 of activity.jsonl doesn't follow the entry before it.", log.Verify().Problem);
    }

    [Fact]
    public async Task Full_files_are_rotated_the_oldest_dropped_and_the_chain_stays_whole()
    {
        var log = new FileAuditLog(_folder, maxFileBytes: 700, files: 3);
        Add(log, 40);

        var read = await log.ReadAsync(Everything(), TestContext.Current.CancellationToken);
        var check = log.Verify();

        Assert.Equal(3, Directory.GetFiles(_folder).Length);
        Assert.All(Directory.GetFiles(_folder), file => Assert.True(new FileInfo(file).Length <= 700));
        Assert.Null(check.Problem);
        Assert.Equal(40, check.Last);
        Assert.True(check.First > 1);
        Assert.Equal(check.Last - check.First + 1, read.Records.Count);
    }

    [Fact]
    public void A_failed_write_is_reported_once_and_never_throws()
    {
        // A file where the folder should be.
        File.WriteAllText(_folder, "in the way");
        var log = new FileAuditLog(_folder);
        var failures = 0;
        log.WriteFailed = _ =>
        {
            failures++;
            log.Append(Start, 7507, AuditLogLevel.Error, "Couldn't write.");
        };

        Add(log, 3);

        Assert.Equal(1, failures);
        File.Delete(_folder);
    }

    [Fact]
    public async Task The_logger_keeps_SHIPs_events_in_the_shape_the_activity_page_reads()
    {
        var log = new FileAuditLog(_folder);
        using var factory = LoggerFactory.Create(builder => builder.AddProvider(new FileAuditLogLoggerProvider(log, TimeProvider.System)));
        var ship = factory.CreateLogger("Ship.Test");
        using (AuditScope.Begin(ship, "admin.test"))
        {
            AuditScope.SetActor("ann", "S-1-5-21-1-2-3-1000");
#pragma warning disable CA1848, CA2254
            ship.LogWarning(new EventId(7001), new InvalidOperationException("secret detail"), "Admin ann was refused.");
            ship.LogInformation("No event ID, so not kept.");
            factory.CreateLogger("Microsoft.Test").LogWarning(new EventId(5), "Not SHIP's.");
#pragma warning restore CA1848, CA2254
        }

        var read = await log.ReadAsync(new(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), [(1, 9999)], null, 10),
            TestContext.Current.CancellationToken);

        var item = ActivityLog.ToEvent(Assert.Single(read.Records));
        Assert.Equal(7001, item.EventId);
        Assert.Equal("ann", item.Actor);
        Assert.Equal("admin.test", item.Operation);
        Assert.Equal("Admin ann was refused.", item.Message);
        Assert.DoesNotContain("secret detail", File.ReadAllText(Current), StringComparison.Ordinal);
    }
}
