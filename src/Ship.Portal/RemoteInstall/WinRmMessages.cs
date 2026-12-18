using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Ship.Portal.RemoteInstall;

/// <summary>
/// The WS-Management messages of the Windows Remote Shell protocol (MS-WSMV): create a shell, run a command, receive its
/// output, signal it and delete the shell. Only what installing the broker needs.
/// </summary>
internal static class WinRmMessages
{
    public const string SoapNamespace = "http://www.w3.org/2003/05/soap-envelope";
    public const string AddressingNamespace = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    public const string WsManNamespace = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    public const string MicrosoftWsManNamespace = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd";
    public const string ShellNamespace = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
    public const string CmdResource = ShellNamespace + "/cmd";
    public const string CreateAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
    public const string DeleteAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
    public const string CommandAction = ShellNamespace + "/Command";
    public const string ReceiveAction = ShellNamespace + "/Receive";
    public const string SignalAction = ShellNamespace + "/Signal";
    public const string TerminateSignal = ShellNamespace + "/signal/terminate";
    public const string DoneState = ShellNamespace + "/CommandState/Done";
    private const string Anonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

    /// <summary>Max size of a reply SHIP asks for. WinRM's own default; output beyond it comes in the next Receive.</summary>
    private const int MaxEnvelopeSize = 153600;

    /// <summary>The error WinRM answers a Receive with when the command printed nothing before the operation timeout.</summary>
    private const string TimedOutCode = "2150858793";

    public static string CreateShell(Uri to, TimeSpan timeout) =>
        Envelope(to, CreateAction, shellId: null, timeout,
            [("WINRS_NOPROFILE", "TRUE"), ("WINRS_CODEPAGE", "65001")],
            writer =>
            {
                writer.WriteStartElement("rsp", "Shell", ShellNamespace);
                writer.WriteElementString("rsp", "InputStreams", ShellNamespace, "stdin");
                writer.WriteElementString("rsp", "OutputStreams", ShellNamespace, "stdout stderr");
                writer.WriteEndElement();
            });

    public static string Command(Uri to, string shellId, string command, string arguments, TimeSpan timeout) =>
        Envelope(to, CommandAction, shellId, timeout,
            [("WINRS_CONSOLEMODE_STDIN", "TRUE"), ("WINRS_SKIP_CMD_SHELL", "FALSE")],
            writer =>
            {
                writer.WriteStartElement("rsp", "CommandLine", ShellNamespace);
                writer.WriteElementString("rsp", "Command", ShellNamespace, command);
                writer.WriteElementString("rsp", "Arguments", ShellNamespace, arguments);
                writer.WriteEndElement();
            });

    public static string Receive(Uri to, string shellId, string commandId, TimeSpan timeout) =>
        Envelope(to, ReceiveAction, shellId, timeout,
            [("WSMAN_CMDSHELL_OPTION_KEEPALIVE", "TRUE")],
            writer =>
            {
                writer.WriteStartElement("rsp", "Receive", ShellNamespace);
                writer.WriteStartElement("rsp", "DesiredStream", ShellNamespace);
                writer.WriteAttributeString("CommandId", commandId);
                writer.WriteString("stdout stderr");
                writer.WriteEndElement();
                writer.WriteEndElement();
            });

    public static string Terminate(Uri to, string shellId, string commandId, TimeSpan timeout) =>
        Envelope(to, SignalAction, shellId, timeout, [],
            writer =>
            {
                writer.WriteStartElement("rsp", "Signal", ShellNamespace);
                writer.WriteAttributeString("CommandId", commandId);
                writer.WriteElementString("rsp", "Code", ShellNamespace, TerminateSignal);
                writer.WriteEndElement();
            });

    public static string DeleteShell(Uri to, string shellId, TimeSpan timeout) =>
        Envelope(to, DeleteAction, shellId, timeout, [], body: null);

    /// <summary>Parses a reply without resolving DTDs or external entities.</summary>
    public static XDocument Parse(string body)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(body), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = WinRmHttpTransport.MaxResponseBytes,
            });
            var document = XDocument.Load(reader);
            return document.Root?.Name == XName.Get("Envelope", SoapNamespace) ? document : throw NotWinRm();
        }
        catch (XmlException exception)
        {
            throw NotWinRm(exception);
        }
    }

    public static string ReadShellId(XDocument reply) =>
        Body(reply).Descendants(XName.Get("ShellId", ShellNamespace)).Select(element => element.Value.Trim()).FirstOrDefault(IsIdentifier)
        ?? Body(reply).Descendants(XName.Get("Selector", WsManNamespace))
            .Where(selector => (string?)selector.Attribute("Name") == "ShellId")
            .Select(selector => selector.Value.Trim()).FirstOrDefault(IsIdentifier)
        ?? throw NotWinRm();

    public static string ReadCommandId(XDocument reply) =>
        Body(reply).Descendants(XName.Get("CommandId", ShellNamespace)).Select(element => element.Value.Trim()).FirstOrDefault(IsIdentifier)
        ?? throw NotWinRm();

    /// <summary>The output in a Receive reply, and whether the command has finished (with its exit code).</summary>
    public static ReceivedOutput ReadReceive(XDocument reply, string commandId)
    {
        var response = Body(reply).Element(XName.Get("ReceiveResponse", ShellNamespace)) ?? throw NotWinRm();
        var chunks = new List<OutputChunk>();
        foreach (var stream in response.Elements(XName.Get("Stream", ShellNamespace)))
        {
            if ((string?)stream.Attribute("CommandId") is { } id && !string.Equals(id, commandId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var name = (string?)stream.Attribute("Name");
            if (name is not ("stdout" or "stderr"))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(stream.Value))
            {
                try
                {
                    chunks.Add(new OutputChunk(name == "stderr", Convert.FromBase64String(stream.Value.Trim())));
                }
                catch (FormatException exception)
                {
                    throw NotWinRm(exception);
                }
            }
        }

        var state = response.Elements(XName.Get("CommandState", ShellNamespace))
            .FirstOrDefault(element => (string?)element.Attribute("CommandId") is not { } id || string.Equals(id, commandId, StringComparison.OrdinalIgnoreCase));
        if (state is null || (string?)state.Attribute("State") != DoneState)
        {
            return new ReceivedOutput(chunks, Done: false, ExitCode: null);
        }

        var exitCodeText = state.Element(XName.Get("ExitCode", ShellNamespace))?.Value.Trim();
        return new ReceivedOutput(chunks, Done: true,
            ExitCode: int.TryParse(exitCodeText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var exitCode) ? exitCode
                : long.TryParse(exitCodeText, NumberStyles.None, CultureInfo.InvariantCulture, out var unsigned) && unsigned <= uint.MaxValue ? unchecked((int)(uint)unsigned)
                : null);
    }

    /// <summary>The fault in a reply, if it is one: its subcode and the most specific message in it.</summary>
    public static WinRmFault? ReadFault(XDocument reply)
    {
        var fault = Body(reply).Element(XName.Get("Fault", SoapNamespace));
        if (fault is null)
        {
            return null;
        }

        var subcode = fault.Element(XName.Get("Code", SoapNamespace))?.Element(XName.Get("Subcode", SoapNamespace))?
            .Element(XName.Get("Value", SoapNamespace))?.Value.Trim();
        var wsmanFault = fault.Descendants().FirstOrDefault(element => element.Name.LocalName == "WSManFault");
        var code = (string?)wsmanFault?.Attribute("Code");
        var message = wsmanFault?.Descendants().FirstOrDefault(element => element.Name.LocalName == "Message")?.Value
            ?? fault.Element(XName.Get("Reason", SoapNamespace))?.Elements(XName.Get("Text", SoapNamespace)).FirstOrDefault()?.Value;
        var isTimeout = code == TimedOutCode || (subcode?.EndsWith(":TimedOut", StringComparison.Ordinal) ?? false);
        return new WinRmFault(subcode, code, Clean(message), isTimeout);
    }

    private static XElement Body(XDocument reply) =>
        reply.Root?.Element(XName.Get("Body", SoapNamespace)) ?? throw NotWinRm();

    // Shell and command IDs are GUIDs; anything else isn't echoed back into the next message.
    private static bool IsIdentifier(string value) => Guid.TryParse(value, out _);

    private static string? Clean(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var cleaned = new string([.. text.Where(c => !char.IsControl(c) || c is '\n' or '\t')]).Trim();
        return cleaned.Length <= 1000 ? cleaned : cleaned[..1000] + "…";
    }

    private static WinRmException NotWinRm(Exception? inner = null) =>
        new(WinRmFailure.Protocol, "The domain controller's answer wasn't a WinRM message SHIP understands.", inner);

    private static string Envelope(Uri to, string action, string? shellId, TimeSpan timeout, (string Name, string Value)[] options, Action<XmlWriter>? body)
    {
        var text = new StringBuilder();
        using (var writer = XmlWriter.Create(text, new XmlWriterSettings { OmitXmlDeclaration = true }))
        {
            writer.WriteStartElement("s", "Envelope", SoapNamespace);
            writer.WriteAttributeString("xmlns", "a", null, AddressingNamespace);
            writer.WriteAttributeString("xmlns", "w", null, WsManNamespace);
            writer.WriteAttributeString("xmlns", "p", null, MicrosoftWsManNamespace);
            writer.WriteAttributeString("xmlns", "rsp", null, ShellNamespace);
            writer.WriteStartElement("s", "Header", SoapNamespace);
            writer.WriteElementString("a", "To", AddressingNamespace, to.AbsoluteUri);
            MustUnderstand(writer, "w", "ResourceURI", WsManNamespace, CmdResource);
            writer.WriteStartElement("a", "ReplyTo", AddressingNamespace);
            MustUnderstand(writer, "a", "Address", AddressingNamespace, Anonymous);
            writer.WriteEndElement();
            MustUnderstand(writer, "a", "Action", AddressingNamespace, action);
            MustUnderstand(writer, "w", "MaxEnvelopeSize", WsManNamespace, MaxEnvelopeSize.ToString(CultureInfo.InvariantCulture));
            writer.WriteElementString("a", "MessageID", AddressingNamespace, "uuid:" + Guid.NewGuid().ToString("D").ToUpperInvariant());
            Locale(writer, "w", WsManNamespace);
            Locale(writer, "p", MicrosoftWsManNamespace);
            writer.WriteElementString("w", "OperationTimeout", WsManNamespace, XmlConvert.ToString(timeout));
            if (shellId is not null)
            {
                writer.WriteStartElement("w", "SelectorSet", WsManNamespace);
                writer.WriteStartElement("w", "Selector", WsManNamespace);
                writer.WriteAttributeString("Name", "ShellId");
                writer.WriteString(shellId);
                writer.WriteEndElement();
                writer.WriteEndElement();
            }

            if (options.Length > 0)
            {
                writer.WriteStartElement("w", "OptionSet", WsManNamespace);
                foreach (var (name, value) in options)
                {
                    writer.WriteStartElement("w", "Option", WsManNamespace);
                    writer.WriteAttributeString("Name", name);
                    writer.WriteString(value);
                    writer.WriteEndElement();
                }

                writer.WriteEndElement();
            }

            writer.WriteEndElement();
            writer.WriteStartElement("s", "Body", SoapNamespace);
            body?.Invoke(writer);
            writer.WriteEndElement();
            writer.WriteEndElement();
        }

        return text.ToString();
    }

    private static void MustUnderstand(XmlWriter writer, string prefix, string name, string ns, string value)
    {
        writer.WriteStartElement(prefix, name, ns);
        writer.WriteAttributeString("s", "mustUnderstand", SoapNamespace, "true");
        writer.WriteString(value);
        writer.WriteEndElement();
    }

    private static void Locale(XmlWriter writer, string prefix, string ns)
    {
        writer.WriteStartElement(prefix, prefix == "w" ? "Locale" : "DataLocale", ns);
        writer.WriteAttributeString("xml", "lang", null, "en-US");
        writer.WriteAttributeString("s", "mustUnderstand", SoapNamespace, "false");
        writer.WriteEndElement();
    }
}

internal sealed record OutputChunk(bool IsError, byte[] Bytes);

internal sealed record ReceivedOutput(IReadOnlyList<OutputChunk> Chunks, bool Done, int? ExitCode);

/// <param name="Subcode">The SOAP subcode, for example <c>w:TimedOut</c> or <c>w:InvalidSelectors</c>.</param>
/// <param name="Code">The WSManFault code, for example <c>2150858793</c>.</param>
internal sealed record WinRmFault(string? Subcode, string? Code, string? Message, bool IsTimeout);
