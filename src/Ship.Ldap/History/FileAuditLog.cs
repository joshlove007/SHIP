using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.History;

namespace Ship.Ldap.History;

/// <summary>
/// SHIP's activity log where there's no Windows event log: the Linux broker and direct LDAP mode. One JSON line per event, only
/// ever appended, in files only the app's own user can open. Every line carries the hash of the line before it, so a line that
/// was changed, removed from the middle or cut short shows up in <see cref="Verify"/>. The hashes aren't keyed: someone who can
/// write the files can rebuild the whole chain, or cut off the newest lines. The newest hash is also logged (event 7508) to the
/// console and any syslog server, which is what to compare against. When a file is full it is renamed and a new one started;
/// the oldest is deleted, so the log stays a bounded size.
/// </summary>
public sealed class FileAuditLog : IAuditLogReader
{
    public const long DefaultMaxFileBytes = 8 * 1024 * 1024;

    public const int DefaultFiles = 8;

    /// <summary>The longest event text kept; the console and syslog still get the whole message.</summary>
    public const int MaxTextLength = 8000;

    private const string Name = "activity";

    // How often a failure to write is reported, so a full disk doesn't fill the container log too.
    private static readonly TimeSpan ReportEvery = TimeSpan.FromHours(1);

    // Events are written as they happen, but a clock can be set back: a search stops only once it is this far before its start.
    private static readonly TimeSpan ClockSlack = TimeSpan.FromDays(1);

    private readonly Lock _gate = new();
    private readonly string _folder;
    private readonly long _maxFileBytes;
    private readonly int _files;
    private (long Id, string Hash)? _head;
    private DateTime _reported = DateTime.MinValue;

    public FileAuditLog(string folder, long maxFileBytes = DefaultMaxFileBytes, int files = DefaultFiles)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentOutOfRangeException.ThrowIfLessThan(files, 1);
        _folder = folder;
        _maxFileBytes = maxFileBytes;
        _files = files;
    }

    public bool IsAvailable => true;

    /// <summary>Told when an event couldn't be written (at most once an hour). Writing never fails the work that logged it.</summary>
    public Action<Exception>? WriteFailed { get; set; }

    /// <summary>Appends one event.</summary>
    public void Append(DateTimeOffset time, int eventId, AuditLogLevel level, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > MaxTextLength)
        {
            text = text[..MaxTextLength];
        }

        Exception failure;
        lock (_gate)
        {
            try
            {
                Write(time.ToUniversalTime(), eventId, level, text);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The head stays: a partly written line isn't an entry, and reading the log again here would mean megabytes per
                // event, under the lock, for as long as writing keeps failing.
                var now = DateTime.UtcNow;
                if (now - _reported < ReportEvery)
                {
                    return;
                }

                _reported = now;
                failure = ex;
            }
        }

        // Outside the lock: reporting logs an event, which comes back here.
        WriteFailed?.Invoke(failure);
    }

    /// <summary>
    /// Checks every entry against the one before it, oldest first. A line that isn't a whole entry is one a crash or a full disk
    /// cut short: the writer goes on from the last whole entry, so it only matters if the entry after it doesn't follow that one.
    /// </summary>
    /// <exception cref="AuditLogException">The files can't be read.</exception>
    public AuditLogCheck Verify()
    {
        var streams = OpenAll();
        try
        {
            long? first = null;
            (long Id, string Hash)? last = null;
            var problems = new List<string>();
            var cut = new List<string>();
            for (var file = streams.Count - 1; file >= 0; file--)
            {
                var number = 0;
                foreach (var line in Lines(streams[file].Stream))
                {
                    number++;
                    var where = string.Create(CultureInfo.InvariantCulture, $"Line {number} of {streams[file].File}");
                    if (Read(line) is not { } entry)
                    {
                        cut.Add($"{where} was cut short.");
                        continue;
                    }

                    if (!string.Equals(entry.Hash, Hash(entry), StringComparison.Ordinal))
                    {
                        problems.Add($"{where} was changed.");
                    }
                    else if (last is { } before && (entry.Id != before.Id + 1 || !string.Equals(entry.Prev, before.Hash, StringComparison.Ordinal)))
                    {
                        problems.Add($"{where} doesn't follow the entry before it.");
                    }

                    first ??= entry.Id;
                    last = (entry.Id, entry.Hash);
                }
            }

            return new AuditLogCheck(first, last?.Id, last?.Hash, Summary(problems), Summary(cut));
        }
        catch (IOException ex)
        {
            throw new AuditLogException($"Reading the activity log failed: {ex.Message}", ex);
        }
        finally
        {
            streams.ForEach(item => item.Stream.Dispose());
        }
    }

    public Task<AuditLogRead> ReadAsync(AuditLogQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        return Task.Run(() =>
        {
            var streams = OpenAll();
            try
            {
                var records = new List<AuditLogRecord>();
                var earliest = query.From - ClockSlack;
                foreach (var (stream, _) in streams)
                {
                    var lines = Lines(stream).ToList();
                    for (var index = lines.Count - 1; index >= 0; index--)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (Read(lines[index]) is not { } entry)
                        {
                            continue;
                        }

                        if (entry.Time < earliest)
                        {
                            return new AuditLogRead(records, false);
                        }

                        if (entry.Time < query.From || entry.Time >= query.To || (query.MaxRecordId is { } newest && entry.Id > newest) ||
                            !query.Ranges.Any(range => entry.Event >= range.First && entry.Event <= range.Last) ||
                            (query.Levels is { } levels && !levels.Contains(entry.Level)))
                        {
                            continue;
                        }

                        if (records.Count >= query.MaxRecords)
                        {
                            return new AuditLogRead(records, true);
                        }

                        records.Add(new AuditLogRecord(entry.Id, entry.Time, entry.Event, entry.Level, entry.Text));
                    }
                }

                return new AuditLogRead(records, false);
            }
            catch (IOException ex)
            {
                throw new AuditLogException($"Reading the activity log failed: {ex.Message}", ex);
            }
            finally
            {
                streams.ForEach(item => item.Stream.Dispose());
            }
        }, cancellationToken);
    }

    // The first of them, and how many there are with the last.
    private static string? Summary(List<string> found) => found.Count switch
    {
        0 => null,
        1 => found[0],
        _ => string.Create(CultureInfo.InvariantCulture, $"{found[0]} ({found.Count} in all, the last: {found[^1]})"),
    };

    private string FilePath(int index) =>
        Path.Combine(_folder, index == 0 ? Name + ".jsonl" : string.Create(CultureInfo.InvariantCulture, $"{Name}.{index}.jsonl"));

    private void Write(DateTimeOffset time, int eventId, AuditLogLevel level, string text)
    {
        var path = FilePath(0);
        PrivateFile.CreateFolder(_folder);
        var head = _head ??= Last();
        var entry = new Entry(head.Id + 1, time, eventId, level, text, head.Hash, string.Empty);
        entry = entry with { Hash = Hash(entry) };
        var line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + "\n");

        var length = File.Exists(path) ? new FileInfo(path).Length : 0;
        if (length > 0 && length + line.Length > _maxFileBytes)
        {
            Rotate();
            length = 0;
        }

        if (!File.Exists(path))
        {
            PrivateFile.Create(path).Dispose();
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read | FileShare.Delete);
        if (length > 0)
        {
            // A line cut short by a crash mustn't take this one with it.
            stream.Position = length - 1;
            var cut = stream.ReadByte() != '\n';
            stream.Position = length;
            if (cut)
            {
                stream.WriteByte((byte)'\n');
            }
        }

        stream.Write(line);
        // Before moving the head on, so a line that never reached the file isn't chained to.
        stream.Flush();
        _head = (entry.Id, entry.Hash);
    }

    private void Rotate()
    {
        File.Delete(FilePath(_files - 1));
        for (var index = _files - 2; index >= 0; index--)
        {
            if (File.Exists(FilePath(index)))
            {
                File.Move(FilePath(index), FilePath(index + 1));
            }
        }
    }

    // The newest whole entry, to carry the chain on from; (0, "") for a new log.
    private (long Id, string Hash) Last()
    {
        for (var index = 0; index < _files; index++)
        {
            if (!File.Exists(FilePath(index)))
            {
                continue;
            }

            using var stream = Open(FilePath(index));
            if (Lines(stream).Select(Read).LastOrDefault(entry => entry is not null) is { } last)
            {
                return (last.Id, last.Hash);
            }
        }

        return (0, string.Empty);
    }

    // Newest file first. Opened while nothing can be renamed, then read without holding up writers.
    private List<(FileStream Stream, string File)> OpenAll()
    {
        var streams = new List<(FileStream, string)>();
        lock (_gate)
        {
            try
            {
                for (var index = 0; index < _files; index++)
                {
                    if (File.Exists(FilePath(index)))
                    {
                        streams.Add((Open(FilePath(index)), Path.GetFileName(FilePath(index))));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                streams.ForEach(item => item.Item1.Dispose());
                throw new AuditLogException($"Reading the activity log failed: {ex.Message}", ex);
            }
        }

        return streams;
    }

    private static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    private static IEnumerable<string> Lines(FileStream stream)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: -1, leaveOpen: true);
        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 0)
            {
                yield return line;
            }
        }
    }

    private static Entry? Read(string line)
    {
        try
        {
            return JsonSerializer.Deserialize<Entry>(line) is { Text: not null, Prev: not null, Hash: not null } entry ? entry : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // The text comes last and nothing before it can hold a line break, so two different entries never hash the same input.
    private static string Hash(Entry entry) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Create(
            CultureInfo.InvariantCulture,
            $"{entry.Prev}\n{entry.Id}\n{entry.Time.UtcTicks}\n{entry.Event}\n{(int)entry.Level}\n{entry.Text}"))));

    private sealed record Entry(long Id, DateTimeOffset Time, int Event, AuditLogLevel Level, string Text, string Prev, string Hash);
}

/// <summary>What <see cref="FileAuditLog.Verify"/> found: the records it holds and the newest one's hash.</summary>
/// <param name="Problem">Entries changed, removed or moved, or null.</param>
/// <param name="CutShort">Lines a write never finished, or null.</param>
public sealed record AuditLogCheck(long? First, long? Last, string? Head, string? Problem, string? CutShort = null);
