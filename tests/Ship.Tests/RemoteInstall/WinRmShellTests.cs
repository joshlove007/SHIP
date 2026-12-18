using System.Text;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

public class WinRmShellTests
{
    private static readonly Uri Endpoint = new("https://dc01.example.test:5986/wsman");

    [Fact]
    public async Task A_command_runs_in_a_new_shell_and_its_output_arrives_as_it_is_printed()
    {
        var winrm = new FakeWinRm(
            new FakeWinRm.Step(Stdout: "==> Installing SHIP broker 1.2.3\r\n    Downloading caf"),
            new FakeWinRm.Step(TimedOut: true),
            new FakeWinRm.Step(Stdout: "\u00e9 done\r\n", Stderr: "WARNING: slow\r\n"),
            new FakeWinRm.Step(ExitCode: 0));
        var stdout = new List<byte>();
        var stderr = new List<byte>();

        int exitCode;
        await using (var shell = await WinRmShell.OpenAsync(winrm, Endpoint, TestContext.Current.CancellationToken))
        {
            exitCode = await shell.RunAsync("powershell.exe", "-NoProfile", chunk => (chunk.IsError ? stderr : stdout).AddRange(chunk.Bytes),
                TestContext.Current.CancellationToken);
        }

        Assert.Equal(0, exitCode);
        Assert.Equal("==> Installing SHIP broker 1.2.3\r\n    Downloading caf\u00e9 done\r\n", Encoding.UTF8.GetString([.. stdout]));
        Assert.Equal("WARNING: slow\r\n", Encoding.UTF8.GetString([.. stderr]));
        Assert.Equal(["Create", "Command", "Receive", "Receive", "Receive", "Receive", "Delete"], winrm.Actions);
        Assert.Equal("powershell.exe", winrm.Command);
        Assert.Equal("-NoProfile", winrm.Arguments);
    }

    [Fact]
    public async Task A_failing_command_reports_its_exit_code()
    {
        var winrm = new FakeWinRm(new FakeWinRm.Step(Stderr: "boom\r\n", ExitCode: 1));

        await using var shell = await WinRmShell.OpenAsync(winrm, Endpoint, TestContext.Current.CancellationToken);
        var exitCode = await shell.RunAsync("powershell.exe", string.Empty, _ => { }, TestContext.Current.CancellationToken);

        Assert.Equal(1, exitCode);
    }

    [Fact]
    public async Task A_dropped_connection_while_waiting_for_output_is_retried_a_few_times_then_reported()
    {
        var recovers = new FakeWinRm(new FakeWinRm.Step(Drop: true), new FakeWinRm.Step(Stdout: "ok\r\n", ExitCode: 0));
        await using (var shell = await WinRmShell.OpenAsync(recovers, Endpoint, TestContext.Current.CancellationToken))
        {
            Assert.Equal(0, await shell.RunAsync("powershell.exe", string.Empty, _ => { }, TestContext.Current.CancellationToken));
        }

        var gone = new FakeWinRm([.. Enumerable.Repeat(new FakeWinRm.Step(Drop: true), 10)]);
        var shell2 = await WinRmShell.OpenAsync(gone, Endpoint, TestContext.Current.CancellationToken);
        var failure = await Assert.ThrowsAsync<WinRmException>(() =>
            shell2.RunAsync("powershell.exe", string.Empty, _ => { }, TestContext.Current.CancellationToken));
        await shell2.DisposeAsync();

        Assert.Equal(WinRmFailure.ConnectionLost, failure.Failure);
        Assert.Equal(4, gone.Actions.Count(action => action == "Receive"));
        Assert.Equal("Delete", gone.Actions[^1]);
    }

    [Fact]
    public async Task After_a_dropped_connection_it_waits_while_WinRM_still_holds_the_lost_Receive()
    {
        var winrm = new FakeWinRm(
            new FakeWinRm.Step(Drop: true),
            new FakeWinRm.Step(Pending: true),
            new FakeWinRm.Step(Pending: true),
            new FakeWinRm.Step(Stdout: "ok\r\n", ExitCode: 0));
        await using var shell = await WinRmShell.OpenAsync(winrm, Endpoint, TestContext.Current.CancellationToken);
        shell.PendingRetryDelay = TimeSpan.Zero;

        Assert.Equal(0, await shell.RunAsync("powershell.exe", string.Empty, _ => { }, TestContext.Current.CancellationToken));

        // Without a dropped connection first, the same fault is an error like any other.
        var unexpected = new FakeWinRm(new FakeWinRm.Step(Pending: true));
        await using var shell2 = await WinRmShell.OpenAsync(unexpected, Endpoint, TestContext.Current.CancellationToken);
        var failure = await Assert.ThrowsAsync<WinRmException>(() => shell2.RunAsync("powershell.exe", string.Empty, _ => { }, TestContext.Current.CancellationToken));
        Assert.Equal("1359", failure.WsManCode);
    }

    [Fact]
    public async Task Cancelling_terminates_the_command_and_deletes_the_shell()
    {
        var winrm = new FakeWinRm { HoldReceive = new TaskCompletionSource() };
        using var cancel = new CancellationTokenSource();

        var shell = await WinRmShell.OpenAsync(winrm, Endpoint, TestContext.Current.CancellationToken);
        var running = shell.RunAsync("powershell.exe", string.Empty, _ => { }, cancel.Token);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
        await shell.DisposeAsync();

        Assert.Equal(["Create", "Command", "Receive", "Signal", "Delete"], winrm.Actions);
    }

    [Fact]
    public async Task A_fault_is_reported_with_the_message_WinRM_gave()
    {
        var winrm = new FakeWinRm { CreateFault = "Access is denied." };

        var failure = await Assert.ThrowsAsync<WinRmException>(() => WinRmShell.OpenAsync(winrm, Endpoint, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.Fault, failure.Failure);
        Assert.Equal("Access is denied.", failure.Message);
        Assert.Equal("w:AccessDenied", failure.FaultCode);
    }

    [Theory]
    [InlineData("<!DOCTYPE s [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>&x;</s:Body></s:Envelope>")]
    [InlineData("<html><body>Not WinRM</body></html>")]
    [InlineData("<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><rsp:Shell xmlns:rsp=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\"><rsp:ShellId>../../x</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>")]
    public async Task Answers_that_are_not_WinRM_are_refused(string body)
    {
        var failure = await Assert.ThrowsAsync<WinRmException>(() =>
            WinRmShell.OpenAsync(new CannedTransport(new WinRmReply(200, body)), Endpoint, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.Protocol, failure.Failure);
    }

    [Fact]
    public void Messages_address_the_shell_resource_and_say_what_they_do()
    {
        var envelope = System.Xml.Linq.XDocument.Parse(WinRmMessages.Receive(Endpoint, FakeWinRm.ShellId, FakeWinRm.CommandId, TimeSpan.FromSeconds(20)));
        string Header(string name, string ns) =>
            envelope.Root!.Element(System.Xml.Linq.XName.Get("Header", WinRmMessages.SoapNamespace))!.Element(System.Xml.Linq.XName.Get(name, ns))!.Value;

        Assert.Equal("https://dc01.example.test:5986/wsman", Header("To", WinRmMessages.AddressingNamespace));
        Assert.Equal(WinRmMessages.CmdResource, Header("ResourceURI", WinRmMessages.WsManNamespace));
        Assert.Equal(WinRmMessages.ReceiveAction, Header("Action", WinRmMessages.AddressingNamespace));
        Assert.Equal("PT20S", Header("OperationTimeout", WinRmMessages.WsManNamespace));
        Assert.Equal(FakeWinRm.ShellId, Header("SelectorSet", WinRmMessages.WsManNamespace));
    }

    private sealed class CannedTransport(WinRmReply reply) : IWinRmTransport
    {
        public Task<WinRmReply> SendAsync(string envelope, CancellationToken cancellationToken) => Task.FromResult(reply);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
