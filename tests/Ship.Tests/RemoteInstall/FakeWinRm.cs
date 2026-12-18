using System.Globalization;
using System.Text;
using System.Xml.Linq;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

/// <summary>
/// A WinRM server in memory: answers the Windows Remote Shell messages the way a domain controller does, plays back the
/// command's output step by step, and records what it was asked.
/// </summary>
internal sealed class FakeWinRm : IWinRmTransport
{
    public const string ShellId = "11111111-2222-3333-4444-555555555555";
    public const string CommandId = "66666666-7777-8888-9999-AAAAAAAAAAAA";

    private const string Shell = WinRmMessages.ShellNamespace;
    private readonly Lock _gate = new();
    private readonly Queue<Step> _output;

    public FakeWinRm(params Step[] output) => _output = new Queue<Step>(output);

    /// <summary>The actions received, in order: Create, Command, Receive, Signal, Delete.</summary>
    public List<string> Actions { get; } = [];

    public string? Command { get; private set; }

    public string? Arguments { get; private set; }

    /// <summary>Answers Create with this fault instead of a shell.</summary>
    public string? CreateFault { get; init; }

    /// <summary>Holds every Receive until it is set, to test cancelling a running command.</summary>
    public TaskCompletionSource? HoldReceive { get; init; }

    /// <summary>How long each Receive takes, so output arrives the way it does from a real DC.</summary>
    public TimeSpan ReceiveDelay { get; init; }

    public bool Disposed { get; private set; }

    /// <param name="Drop">The connection drops instead of an answer.</param>
    /// <param name="TimedOut">WinRM's "nothing yet" fault.</param>
    /// <param name="ExitCode">The command finished with this code.</param>
    /// <param name="Pending">WinRM still holds a Receive whose answer was lost with a dropped connection.</param>
    public sealed record Step(string? Stdout = null, string? Stderr = null, bool TimedOut = false, int? ExitCode = null, bool Drop = false, bool Pending = false);

    public async Task<WinRmReply> SendAsync(string envelope, CancellationToken cancellationToken)
    {
        var request = XDocument.Parse(envelope);
        var header = request.Root!.Element(XName.Get("Header", WinRmMessages.SoapNamespace))!;
        var action = header.Element(XName.Get("Action", WinRmMessages.AddressingNamespace))!.Value;
        var name = action[(action.LastIndexOf('/') + 1)..];
        lock (_gate)
        {
            Actions.Add(name);
        }

        if (name != "Create")
        {
            Assert.Equal(ShellId, header.Descendants(XName.Get("Selector", WinRmMessages.WsManNamespace)).Single().Value);
        }

        switch (name)
        {
            case "Create":
                return CreateFault is { } fault ? Fault("w:AccessDenied", "5", fault) : Reply($"<rsp:Shell><rsp:ShellId>{ShellId}</rsp:ShellId></rsp:Shell>");

            case "Command":
                var line = request.Descendants(XName.Get("CommandLine", Shell)).Single();
                Command = line.Element(XName.Get("Command", Shell))!.Value;
                Arguments = line.Element(XName.Get("Arguments", Shell))!.Value;
                return Reply($"<rsp:CommandResponse><rsp:CommandId>{CommandId}</rsp:CommandId></rsp:CommandResponse>");

            case "Receive":
                if (HoldReceive is { } hold)
                {
                    await hold.Task.WaitAsync(cancellationToken);
                }

                await Task.Delay(ReceiveDelay, cancellationToken);

                Step step;
                lock (_gate)
                {
                    step = _output.Count > 0 ? _output.Dequeue() : new Step(ExitCode: 0);
                }

                if (step.Drop)
                {
                    throw new WinRmException(WinRmFailure.ConnectionLost, "The connection to the domain controller dropped.");
                }

                if (step.Pending)
                {
                    return Fault("w:InternalError", "1359", "An internal error occurred.");
                }

                if (step.TimedOut)
                {
                    return Fault("w:TimedOut", "2150858793", "The WS-Management service cannot complete the operation within the time specified in OperationTimeout.");
                }

                var streams = new StringBuilder();
                foreach (var (stream, text) in new[] { ("stdout", step.Stdout), ("stderr", step.Stderr) })
                {
                    if (text is not null)
                    {
                        streams.Append(CultureInfo.InvariantCulture, $"<rsp:Stream Name=\"{stream}\" CommandId=\"{CommandId}\">{Convert.ToBase64String(Encoding.UTF8.GetBytes(text))}</rsp:Stream>");
                    }
                }

                var state = step.ExitCode is { } exitCode
                    ? $"<rsp:Stream Name=\"stdout\" CommandId=\"{CommandId}\" End=\"true\"></rsp:Stream>" +
                      $"<rsp:CommandState CommandId=\"{CommandId}\" State=\"{WinRmMessages.DoneState}\"><rsp:ExitCode>{exitCode.ToString(CultureInfo.InvariantCulture)}</rsp:ExitCode></rsp:CommandState>"
                    : $"<rsp:CommandState CommandId=\"{CommandId}\" State=\"{Shell}/CommandState/Running\"></rsp:CommandState>";
                return Reply($"<rsp:ReceiveResponse>{streams}{state}</rsp:ReceiveResponse>");

            case "Signal":
                Assert.Equal(WinRmMessages.TerminateSignal, request.Descendants(XName.Get("Code", Shell)).Single().Value);
                return Reply("<rsp:SignalResponse/>");

            case "Delete":
                return Reply(string.Empty);

            default:
                throw new InvalidOperationException($"Unexpected action {action}");
        }
    }

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return ValueTask.CompletedTask;
    }

    private static WinRmReply Reply(string body) => new(200,
        $"<s:Envelope xmlns:s=\"{WinRmMessages.SoapNamespace}\" xmlns:rsp=\"{Shell}\"><s:Header/><s:Body>{body}</s:Body></s:Envelope>");

    private static WinRmReply Fault(string subcode, string code, string message) => new(500,
        $"<s:Envelope xmlns:s=\"{WinRmMessages.SoapNamespace}\" xmlns:w=\"{WinRmMessages.WsManNamespace}\"><s:Header/><s:Body><s:Fault>" +
        $"<s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>{subcode}</s:Value></s:Subcode></s:Code>" +
        $"<s:Reason><s:Text xml:lang=\"en-US\">{message}</s:Text></s:Reason>" +
        $"<s:Detail><f:WSManFault xmlns:f=\"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault\" Code=\"{code}\" Machine=\"dc01\"><f:Message>{message}</f:Message></f:WSManFault></s:Detail>" +
        "</s:Fault></s:Body></s:Envelope>");
}
