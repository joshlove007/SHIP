using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;
using Ship.Broker.Linux;

namespace Ship.Tests.LinuxBroker;

/// <summary>Events on stdout keep SHIP's event IDs, one line each.</summary>
public sealed class ConsoleFormatterTests
{
    private static string Format(ShipConsoleFormatter formatter, LogLevel level, int eventId, string message, Exception? exception = null)
    {
        using var writer = new StringWriter { NewLine = "\n" };
        formatter.Write(new LogEntry<string>(level, "Ship.Broker.Linux.Test", new EventId(eventId), message, exception, (state, _) => state), scopeProvider: null, writer);
        return writer.ToString();
    }

    [Fact]
    public void A_line_has_the_time_the_level_the_event_id_and_the_message()
    {
        var line = Format(new ShipConsoleFormatter(systemd: false), LogLevel.Warning, 3004, "Couldn't reach the SHIP portal. Retrying in 2 s.");

        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z warn \[3004\] Couldn't reach the SHIP portal\. Retrying in 2 s\.\n$", line);
    }

    [Fact]
    public void Line_breaks_in_a_message_do_not_make_a_second_event()
    {
        var line = Format(new ShipConsoleFormatter(systemd: false), LogLevel.Error, 7101, "first\r\nsecond\nthird\rfourth");

        Assert.Single(line.TrimEnd('\n').Split('\n'));
        Assert.EndsWith("[7101] first second third fourth\n", line, StringComparison.Ordinal);
    }

    [Fact]
    public void An_exception_follows_on_indented_lines()
    {
        var line = Format(new ShipConsoleFormatter(systemd: false), LogLevel.Error, 3004, "Failed.", new InvalidOperationException("boom"));

        var lines = line.TrimEnd('\n').Split('\n');
        Assert.True(lines.Length > 1);
        Assert.All(lines.Skip(1), l => Assert.StartsWith("    ", l, StringComparison.Ordinal));
        Assert.Contains("boom", lines[1], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(LogLevel.Information, "<6>")]
    [InlineData(LogLevel.Warning, "<4>")]
    [InlineData(LogLevel.Error, "<3>")]
    public void Under_systemd_the_journal_gets_a_priority_and_no_time(LogLevel level, string priority)
    {
        var line = Format(new ShipConsoleFormatter(systemd: true), level, 3005, "The SHIP portal closed the connection; reconnecting.");

        Assert.Equal($"{priority}[3005] The SHIP portal closed the connection; reconnecting.\n", line);
    }

    [Fact]
    public void SHIPs_formatter_stays_when_systemd_picks_its_own_afterwards()
    {
        var services = new ServiceCollection();
        services.AddLogging(BrokerHost.ConfigureLogging);
        // What AddSystemd does under systemd, after the logging is set up.
        services.Configure<ConsoleLoggerOptions>(options => options.FormatterName = ConsoleFormatterNames.Systemd);
        using var provider = services.BuildServiceProvider();

        Assert.Equal(ShipConsoleFormatter.FormatterName, provider.GetRequiredService<IOptions<ConsoleLoggerOptions>>().Value.FormatterName);
    }
}
