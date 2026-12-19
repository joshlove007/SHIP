using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// The <c>AuditForwarding</c> section of the broker policy (<c>policy.json</c> on the DC): sends SHIP's audit events (the
/// ones it writes to the Application log) to a syslog server as RFC 5424 messages, over UDP, TCP or TLS. Each message carries
/// the event ID, who acted, what it was about, the outcome and the browser's address as structured data, and the event's own
/// message; never a password, code, token or attribute value (the event log's messages never hold them either).
/// </summary>
/// <example>
/// <code>
/// "AuditForwarding": {
///   "Enabled": true,
///   "Host": "siem.example.com",
///   "Port": 6514,
///   "Protocol": "Tls",
///   "MinimumSeverity": "Information",
///   "EventIds": [ "1000-1999", "7000-7999" ]
/// }
/// </code>
/// </example>
[SettingsSection("Audit forwarding", Description = "Send SHIP's audit events to a syslog server (RFC 5424 over UDP, TCP or TLS), besides the event log. Messages say who did what and how it went; never passwords, codes or tokens.", Order = 95)]
public sealed class AuditForwardingPolicy : IValidatableObject
{
    public const string SectionName = "AuditForwarding";

    public const int DefaultUdpTcpPort = 514;
    public const int DefaultTlsPort = 6514;
    public const int MaxCertificateLength = 16 * 1024;

    /// <summary>Turns forwarding on. Default: off.</summary>
    [Display(Name = "Forward audit events", Description = "Send each audit event to the syslog server below as well as to the event log.", GroupName = "Server", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>The syslog server, by name or IP address. Default: none.</summary>
    [Display(Name = "Server", Description = "The syslog server's name (as on its certificate, for TLS) or IP address, for example siem.example.com. Link-local, multicast and broadcast addresses are refused.", GroupName = "Server", Order = 2)]
    [MaxLength(253)]
    public string? Host { get; set; }

    /// <summary>The port. Default: 6514 for <see cref="SyslogProtocol.Tls"/>, 514 otherwise.</summary>
    [Display(Name = "Port", Description = "Leave it empty for the usual port: 6514 with TLS, 514 with UDP or TCP.", GroupName = "Server", Order = 3)]
    [Range(1, 65535)]
    public int? Port { get; set; }

    /// <summary>How messages travel. Default: <see cref="SyslogProtocol.Tls"/>.</summary>
    [Display(Name = "Protocol", Description = "TLS (RFC 5425) keeps names and addresses private on the way. UDP (RFC 5426) can lose messages without anyone noticing; TCP (RFC 6587) isn't encrypted.", GroupName = "Server", Order = 4)]
    public SyslogProtocol Protocol { get; set; } = SyslogProtocol.Tls;

    /// <summary>
    /// For TLS: the CA certificate (PEM) that issued the server's certificate, instead of the DC's trusted roots. The server's
    /// name must still match its certificate. Default: none (the DC's trusted roots).
    /// </summary>
    [Display(Name = "CA certificate", Description = "TLS only. The PEM of the CA that issued the server's certificate, if the domain controller doesn't already trust it. The name must still match.", GroupName = "Certificate", Order = 10)]
    [SettingEditor(SettingEditor.MultilineText)]
    [MaxLength(MaxCertificateLength)]
    public string? CaCertificate { get; set; }

    /// <summary>
    /// For TLS: the SHA-256 of the server certificate's public key (SubjectPublicKeyInfo), in base64 or hex. When set, only a
    /// server with that key is accepted, whoever issued its certificate. Default: none.
    /// </summary>
    [Display(Name = "Public key pin", Description = "TLS only. The SHA-256 of the server's public key, as 44 characters of base64 or 64 hex digits. When set, only a server with that key is accepted, whoever issued its certificate.", GroupName = "Certificate", Order = 11)]
    [MaxLength(100)]
    public string? CertificatePin { get; set; }

    /// <summary>Events below this level aren't forwarded. Default: <see cref="AuditSeverity.Information"/> (everything).</summary>
    [Display(Name = "Minimum severity", Description = "Information sends everything; Warning sends refusals and problems; Error only failures.", GroupName = "What to send", Order = 20)]
    public AuditSeverity MinimumSeverity { get; set; } = AuditSeverity.Information;

    /// <summary>
    /// Only these event IDs or ranges (<c>7005</c>, <c>1000-1999</c>) are forwarded. Default: none, which forwards every event
    /// with an ID.
    /// </summary>
    [Display(Name = "Event IDs", Description = "Only forward these event IDs or ranges, for example 1001 or 7000-7999. Leave it empty to forward every event. The IDs are listed in the broker's documentation.", GroupName = "What to send", Order = 21)]
    [MaxLength(100)]
    public IReadOnlyList<string> EventIds { get; set; } = [];

    /// <summary>The syslog facility. Default: <see cref="SyslogFacility.AuthPriv"/>.</summary>
    [Display(Name = "Facility", Description = "The syslog facility messages are sent with.", GroupName = "What to send", Order = 22)]
    public SyslogFacility Facility { get; set; } = SyslogFacility.AuthPriv;

    /// <summary>
    /// How many events wait while the server can't be reached. When it's full, the oldest are dropped (counted, and said in
    /// event 8302). Default: 10000.
    /// </summary>
    [Display(Name = "Queue size", Description = "How many events wait while the server can't be reached. When it's full the oldest are dropped, and the event log says how many.", GroupName = "What to send", Order = 23)]
    [Range(100, 100_000)]
    public int QueueSize { get; set; } = 10_000;

    public int EffectivePort => Port is > 0 and <= 65535 ? Port.Value : Protocol == SyslogProtocol.Tls ? DefaultTlsPort : DefaultUdpTcpPort;

    /// <summary>Whether events go out at all: turned on, with a server.</summary>
    public bool IsOn => Enabled && !string.IsNullOrWhiteSpace(Host);

    /// <summary>Where messages go, compared to decide when to connect again.</summary>
    public SyslogTarget Target => new(Host?.Trim() ?? string.Empty, EffectivePort, Protocol, Blank(CaCertificate), Blank(CertificatePin));

    // Read once per copy of the settings (each change binds a new one). A list that doesn't parse forwards nothing.
    private AuditEventFilter Filter => field ??= AuditEventFilter.Parse(EventIds) ?? AuditEventFilter.Nothing;

    /// <summary>Whether an event with this ID and level goes out under these settings.</summary>
    public bool Accepts(int eventId, AuditSeverity severity) => IsOn && eventId > 0 && severity >= MinimumSeverity && Filter.Contains(eventId);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Enabled && string.IsNullOrWhiteSpace(Host))
        {
            yield return new ValidationResult("Enter the syslog server to forward events to.", [nameof(Host)]);
        }

        if (!string.IsNullOrWhiteSpace(Host) && SyslogAddress.Problem(Host) is { } hostProblem)
        {
            yield return new ValidationResult(hostProblem, [nameof(Host)]);
        }

        if (Protocol != SyslogProtocol.Tls)
        {
            if (!string.IsNullOrWhiteSpace(CaCertificate))
            {
                yield return new ValidationResult("A CA certificate only applies to TLS. Choose TLS or clear it.", [nameof(CaCertificate)]);
            }

            if (!string.IsNullOrWhiteSpace(CertificatePin))
            {
                yield return new ValidationResult("A public key pin only applies to TLS. Choose TLS or clear it.", [nameof(CertificatePin)]);
            }
        }

        if (!string.IsNullOrWhiteSpace(CaCertificate) && SyslogCertificates.ParseAuthorities(CaCertificate) is null)
        {
            yield return new ValidationResult(
                "This isn't a PEM certificate. Paste it with its -----BEGIN CERTIFICATE----- and -----END CERTIFICATE----- lines.", [nameof(CaCertificate)]);
        }

        if (!string.IsNullOrWhiteSpace(CertificatePin) && SyslogCertificates.ParsePin(CertificatePin) is null)
        {
            yield return new ValidationResult("Enter the SHA-256 of the public key: 44 characters of base64 or 64 hex digits.", [nameof(CertificatePin)]);
        }

        if (AuditEventFilter.Parse(EventIds) is null)
        {
            var invalid = EventIds.FirstOrDefault(item => AuditEventFilter.Parse([item]) is null);
            yield return new ValidationResult(
                $"\"{invalid?.Trim()}\" isn't an event ID or a range. Write each one like 7005 or 7000-7999.", [nameof(EventIds)]);
        }
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
