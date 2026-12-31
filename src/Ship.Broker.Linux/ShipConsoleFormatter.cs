using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;

namespace Ship.Broker.Linux;

/// <summary>
/// One line per event on stdout (<c>docker logs</c>, journald): time, level, SHIP's event ID in brackets, then the message,
/// the same text the Windows broker writes to the Application log under that ID. Exceptions follow on their own lines. When
/// the host is systemd, the time is left out (the journal adds its own) and the level is a syslog priority prefix.
/// </summary>
internal sealed class ShipConsoleFormatter : ConsoleFormatter
{
    public const string FormatterName = "ship";

    private readonly bool _systemd;

    public ShipConsoleFormatter()
        : this(systemd: Microsoft.Extensions.Hosting.Systemd.SystemdHelpers.IsSystemdService())
    {
    }

    internal ShipConsoleFormatter(bool systemd)
        : base(FormatterName)
    {
        _systemd = systemd;
    }

    public override void Write<TState>(in LogEntry<TState> logEntry, IExternalScopeProvider? scopeProvider, TextWriter textWriter)
    {
        var message = logEntry.Formatter?.Invoke(logEntry.State, logEntry.Exception);
        if (message is null && logEntry.Exception is null)
        {
            return;
        }

        var level = logEntry.LogLevel;
        if (_systemd)
        {
            textWriter.Write(SyslogPrefix(level));
        }
        else
        {
            textWriter.Write(DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture));
            textWriter.Write(' ');
            textWriter.Write(LevelName(level));
            textWriter.Write(' ');
        }

        textWriter.Write('[');
        textWriter.Write(logEntry.EventId.Id);
        textWriter.Write("] ");
        textWriter.Write(OneLine(message));
        textWriter.WriteLine();
        if (logEntry.Exception is { } exception)
        {
            foreach (var line in exception.ToString().Split('\n'))
            {
                textWriter.Write(_systemd ? SyslogPrefix(level) : "    ");
                textWriter.WriteLine(line.TrimEnd('\r'));
            }
        }
    }

    /// <summary>A message with line breaks would look like several events; they're kept as one line.</summary>
    internal static string OneLine(string? message) =>
        message is null ? string.Empty : message.Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');

    private static string LevelName(LogLevel level) => level switch
    {
        LogLevel.Trace => "trce",
        LogLevel.Debug => "dbug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "fail",
        LogLevel.Critical => "crit",
        _ => "none",
    };

    // systemd reads <N> at the start of a line as the syslog priority.
    private static string SyslogPrefix(LogLevel level) => level switch
    {
        LogLevel.Trace or LogLevel.Debug => "<7>",
        LogLevel.Information => "<6>",
        LogLevel.Warning => "<4>",
        LogLevel.Error => "<3>",
        LogLevel.Critical => "<2>",
        _ => "<6>",
    };
}
