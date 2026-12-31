using System.Net;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Ship.Channel;
using Ship.Portal.Hosting;

namespace Ship.Portal.Broker;

internal static partial class BrokerChannelSetup
{
    /// <summary>Registers the channel services and, when <see cref="BrokerChannelOptions.ChannelPort"/> is set, the TLS listener for it.</summary>
    // Read strictly: a value that isn't Auto or Always stops the portal starting rather than silently skipping the code.
    private static SetupOptions SetupOptionsFrom(ConfigurationManager configuration, PortalHostingOptions hosting)
    {
        var options = new SetupOptions();
        configuration.GetSection(SetupOptions.SectionName).Bind(options);
        // The site's own names count as trusted for skipping the setup code; anything else could be a rebound name.
        if (Uri.TryCreate(hosting.PublicUrl, UriKind.Absolute, out var url))
        {
            options.TrustedHosts.Add(url.Host);
        }

        foreach (var host in hosting.HostRedirects.Keys)
        {
            options.TrustedHosts.Add(host);
        }
        return Enum.IsDefined(options.RequireCode) ? options : throw new InvalidOperationException($"{SetupOptions.SectionName}:RequireCode must be Auto or Always.");
    }

    public static void AddShipBrokerChannel(this WebApplicationBuilder builder, PortalHostingOptions hosting, BrokerChannelOptions channel)
    {
        var dataPath = hosting.GetDataPath(builder.Environment.ContentRootPath);
        var identity = PortalChannelIdentity.LoadOrCreate(PrivateDirectory.Ensure(Path.Combine(dataPath, "keys")));

        builder.Services.AddSingleton(channel);
        builder.Services.AddSingleton(identity);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton(new BrokerTrustStore(dataPath));
        builder.Services.AddSingleton<EnrollmentService>();
        builder.Services.AddSingleton(SetupOptionsFrom(builder.Configuration, hosting));
        builder.Services.AddSingleton<SetupCodeService>();
        builder.Services.AddSingleton<BrokerHub>();
        builder.Services.AddHostedService(services => ActivatorUtilities.CreateInstance<OfflineAlerts>(services, dataPath));
        builder.Services.AddSingleton(BrokerRelease.FromConfiguration(builder.Configuration));

        var address = hosting.GetListenAddress();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            Listen(kestrel, address, hosting.HttpPort, _ => { });
            if (channel.ChannelPort <= 0)
            {
                return;
            }

            Listen(kestrel, address, channel.ChannelPort, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = identity.Certificate;
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                // Brokers use self-signed certificates; the endpoint checks the pinned fingerprint instead of a chain.
                https.ClientCertificateValidation = (_, _, _) => true;
            }));
        });
    }

    // ListenAnyIP binds IPv6 with dual-stack and falls back to IPv4 on hosts without IPv6; Listen(IPv6Any) would not.
    private static void Listen(KestrelServerOptions kestrel, IPAddress? address, int port, Action<ListenOptions> configure)
    {
        if (address is null)
        {
            kestrel.ListenAnyIP(port, configure);
        }
        else
        {
            kestrel.Listen(address, port, configure);
        }
    }

    /// <summary>
    /// Keeps the channel and the website apart: the channel path only answers on the channel port, and the channel port
    /// serves nothing else. That way the reverse proxy can never reach the channel and the broker can't reach the UI.
    /// </summary>
    public static IApplicationBuilder UseShipChannelPortIsolation(this IApplicationBuilder app, BrokerChannelOptions channel) =>
        app.Use((context, next) =>
        {
            if (IsOnChannelPort(context, channel) != IsChannelPath(context.Request.Path))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return Task.CompletedTask;
            }

            return next(context);
        });

    private static bool IsOnChannelPort(HttpContext context, BrokerChannelOptions channel) =>
        channel.ChannelPort > 0 && context.Connection.LocalPort == channel.ChannelPort;

    // Routing treats "/broker/channel/" like "/broker/channel", so the isolation check has to as well.
    internal static bool IsChannelPath(PathString path) =>
        string.Equals(path.Value?.TrimEnd('/'), ChannelProtocol.Path, StringComparison.OrdinalIgnoreCase);

    public static void MapShipBrokerChannel(this WebApplication app) =>
        app.Map(ChannelProtocol.Path, async (HttpContext context, BrokerHub hub, BrokerTrustStore trust, EnrollmentService enrollment, BrokerChannelOptions channel, DirectLdap.LdapModeStore ldap, ILogger<BrokerHub> logger) =>
        {
            // Second line of defence behind UseShipChannelPortIsolation: never serve the channel on the website port.
            if (!IsOnChannelPort(context, channel))
            {
                return Results.NotFound();
            }

            // Errors here are for the broker, not a browser: don't re-execute them into the website's error pages.
            if (context.Features.Get<IStatusCodePagesFeature>() is { } statusCodePages)
            {
                statusCodePages.Enabled = false;
            }

            if (!context.WebSockets.IsWebSocketRequest)
            {
                return Results.BadRequest();
            }

            var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
            if (certificate is null)
            {
                return Results.Unauthorized();
            }

            var fingerprint = CertificateFingerprint.Of(certificate);
            if (!trust.IsTrusted(fingerprint))
            {
                var code = context.Request.Headers[ChannelProtocol.EnrollmentHeader].ToString();
                // In direct LDAP mode no broker may pair; setup has to be opened again first.
                if (ldap.IsConfigured || !enrollment.TryEnroll(code, fingerprint))
                {
                    LogRejectedBroker(logger, context.Connection.RemoteIpAddress?.ToString(), fingerprint);
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }

                LogEnrolledBroker(logger, context.Connection.RemoteIpAddress?.ToString(), fingerprint);
            }

            using var socket = await context.WebSockets.AcceptWebSocketAsync();
            // Trust is checked again when the hello arrives: an unpair in between must not let this broker back in.
            await hub.RunConnectionAsync(socket, context.RequestAborted, () => trust.IsTrusted(fingerprint));
            return Results.Empty;
        });

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused a broker connection from {RemoteAddress}: certificate {Fingerprint} isn't trusted and no valid enrollment code was sent.")]
    private static partial void LogRejectedBroker(ILogger logger, string? remoteAddress, string fingerprint);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Enrolled a new broker from {RemoteAddress} with certificate {Fingerprint}.")]
    private static partial void LogEnrolledBroker(ILogger logger, string? remoteAddress, string fingerprint);
}
