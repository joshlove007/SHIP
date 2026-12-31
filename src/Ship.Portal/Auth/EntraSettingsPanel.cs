using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Settings;

namespace Ship.Portal.Auth;

/// <summary>
/// What the app registration needs from the portal, shown under the "Sign in with Microsoft" settings: the redirect URI to
/// register and the certificate to upload (its thumbprint and a download link, or a button that creates it), or a note that a
/// client secret is used.
/// </summary>
internal sealed partial class EntraSettingsPanel(
    IOptions<EntraSignInOptions> options, EntraClientCertificate certificate, AdminClient admin, ILogger<EntraSettingsPanel> logger) : ISettingsPanel
{
    public string Section => "EntraSignIn";

    public async Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var items = new List<SettingsInfoItem>();
        var links = new List<SettingsLink>();
        var actions = new List<SettingsPanelAction>();
        try
        {
            var baseUrl = options.Value.GetPublicBaseUrl() ?? context.BaseUri.GetLeftPart(UriPartial.Path).TrimEnd('/');
            items.Add(new SettingsInfoItem("Redirect URI", baseUrl + EntraSignInEndpoints.CallbackPath,
                "Register this under Authentication, platform Web. Set Ship__EntraSignIn__PublicBaseUrl if people reach SHIP at another address."));
        }
        catch (InvalidOperationException ex)
        {
            items.Add(new SettingsInfoItem("Redirect URI", ex.Message, Copyable: false));
        }

        if (options.Value.UsesClientSecret)
        {
            items.Add(new SettingsInfoItem("Client credential", "A client secret from the container's settings", "The certificate isn't used while a client secret is set.", Copyable: false));
        }
        else
        {
            try
            {
                if (certificate.Thumbprint is { } thumbprint)
                {
                    items.Add(new SettingsInfoItem("Certificate thumbprint", thumbprint,
                        "Upload the certificate under Certificates & secrets; Entra should show this thumbprint."));
                    links.Add(new SettingsLink("Download certificate", EntraSignInEndpoints.CertificatePath, Download: true));
                }
                else
                {
                    // Made only when an admin asks, never by showing this page.
                    items.Add(new SettingsInfoItem("Certificate", "None yet. Create it, then download it and upload it to the app registration.", Copyable: false));
                    actions.Add(new SettingsPanelAction("Create certificate", CreateCertificateAsync,
                        "Makes the certificate SHIP signs in to Microsoft with. Its private key stays in /config/keys.", NeedsSavedSettings: false));
                }
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
            {
                items.Add(new SettingsInfoItem("Certificate", "SHIP couldn't read its certificate in /config/keys. Check the container log.", Copyable: false));
            }
        }

        var capabilities = (await admin.GetCapabilitiesAsync(context.User, cancellationToken)).Value;
        return new SettingsPanelContent(
            "App registration",
            "What to enter in the Entra admin center for SHIP's app registration. docs/entra.md walks through it.",
            items,
            links,
            actions,
            capabilities?.MicrosoftSignInTimeMissing == true ? $"{EntraSignInTimeWarning.Message} {EntraSignInTimeWarning.Steps}" : null);
    }

    private async Task<SettingsActionResult> CreateCertificateAsync(SettingsPanelContext context, string? input, CancellationToken cancellationToken)
    {
        // Asked again now: the page may have been open since before the admin lost the right. A new certificate is a change of trust.
        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(context.User, cancellationToken, alwaysAsks: true);
        if (!allowed)
        {
            return new SettingsActionResult(false, Components.Common.ShipText.Describe(errorCode, "SHIP couldn't check that you may change settings. Try again."));
        }

        try
        {
            var thumbprint = certificate.Create().Thumbprint;
            return new SettingsActionResult(true, $"SHIP created its certificate (thumbprint {thumbprint}). Reload this page to download it, then upload it to the app registration.");
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            LogCertificateNotCreated(logger, ex);
            return new SettingsActionResult(false, "SHIP couldn't create its certificate in /config/keys. Check the container log.");
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "SHIP couldn't create its certificate for Sign in with Microsoft in the private keys directory.")]
    private static partial void LogCertificateNotCreated(ILogger logger, Exception exception);
}