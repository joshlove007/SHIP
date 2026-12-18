using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Ship.Portal.Settings;

namespace Ship.Portal.Auth;

/// <summary>
/// What the app registration needs from the portal, shown under the "Sign in with Microsoft" settings: the redirect URI to
/// register and the certificate to upload (its thumbprint and a download link), or a note that a client secret is used.
/// </summary>
internal sealed class EntraSettingsPanel(IOptions<EntraSignInOptions> options, EntraClientCertificate certificate) : ISettingsPanel
{
    public string Section => "EntraSignIn";

    public Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var items = new List<SettingsInfoItem>();
        var links = new List<SettingsLink>();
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
                items.Add(new SettingsInfoItem("Certificate thumbprint", certificate.Thumbprint,
                    "Upload the certificate under Certificates & secrets; Entra should show this thumbprint."));
                links.Add(new SettingsLink("Download certificate", EntraSignInEndpoints.CertificatePath, Download: true));
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
            {
                items.Add(new SettingsInfoItem("Certificate", "SHIP couldn't create or read its certificate in /config/keys. Check the container log.", Copyable: false));
            }
        }

        return Task.FromResult<SettingsPanelContent?>(new SettingsPanelContent(
            "App registration",
            "What to enter in the Entra admin center for SHIP's app registration. docs/entra.md walks through it.",
            items,
            links));
    }
}
