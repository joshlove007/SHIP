using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Ship.Portal.Broker;

/// <summary>
/// The broker release that belongs to this portal. The release workflow bakes <c>broker-release.json</c> into the image
/// (see <c>docker/Dockerfile</c>) with the version, the SHA-256 of that release's <c>ship-broker.exe</c> and of
/// <c>install-broker.ps1</c>, so the setup page can offer a one-paste install pinned to exactly those files. Development
/// and CI builds have no such file, and the setup page falls back to the manual steps.
/// </summary>
internal sealed partial class BrokerRelease
{
    public const string SectionName = "Ship:BrokerRelease";
    public const string FileName = "broker-release.json";
    public const string DefaultRepository = "joshlove007/SHIP";

    public BrokerRelease(string? version, string? sha256, string? scriptSha256, string? repository)
    {
        Repository = string.IsNullOrWhiteSpace(repository) ? DefaultRepository : repository.Trim();
        if (version is null || !VersionPattern().IsMatch(version) ||
            sha256 is null || !HashPattern().IsMatch(sha256) ||
            scriptSha256 is null || !HashPattern().IsMatch(scriptSha256) ||
            !RepositoryPattern().IsMatch(Repository))
        {
            return;
        }

        Version = version;
        Sha256 = sha256.ToLowerInvariant();
        ScriptSha256 = scriptSha256.ToLowerInvariant();
        IsConfigured = true;
    }

    public static BrokerRelease FromConfiguration(IConfiguration configuration)
    {
        var section = configuration.GetSection(SectionName);
        return new BrokerRelease(section["Version"], section["Sha256"], section["ScriptSha256"], section["Repository"]);
    }

    /// <summary>True when this portal was built by the release workflow and knows its broker's version and hashes.</summary>
    [MemberNotNullWhen(true, nameof(Version), nameof(Sha256), nameof(ScriptSha256), nameof(ReleasePage))]
    public bool IsConfigured { get; }

    /// <summary>For example <c>1.2.3</c>, without the <c>v</c> of the tag.</summary>
    public string? Version { get; }

    /// <summary>SHA-256 of the release's <c>ship-broker.exe</c>, lowercase hex.</summary>
    public string? Sha256 { get; }

    /// <summary>SHA-256 of the release's <c>install-broker.ps1</c>, lowercase hex.</summary>
    public string? ScriptSha256 { get; }

    /// <summary>The GitHub repository (<c>owner/name</c>) that published the release.</summary>
    public string Repository { get; }

    public Uri? ReleasePage => IsConfigured ? new Uri($"https://github.com/{Repository}/releases/tag/v{Version}") : null;

    /// <summary>
    /// One line to paste into an elevated PowerShell window (5.1 or 7) on the domain controller. It downloads the release's
    /// install script, refuses to run it unless its hash is the one this portal was built with, and runs it with the
    /// version and the hash the script must find on <c>ship-broker.exe</c>. Without <paramref name="token"/> it upgrades an
    /// already paired broker. <paramref name="unattended"/> (for running it over WinRM) makes a failure end PowerShell with
    /// exit code 1, which would close a console window.
    /// </summary>
    public string InstallCommand(string? token, bool unattended = false)
    {
        if (!IsConfigured)
        {
            throw new InvalidOperationException("This portal wasn't built from a release.");
        }

        var arguments = $"-Version '{Version}' -Sha256 '{Sha256}'";
        if (Repository != DefaultRepository)
        {
            arguments += $" -Repository '{Repository}'";
        }

        if (!string.IsNullOrEmpty(token))
        {
            arguments += $" -Token '{token}'";
        }

        if (unattended)
        {
            arguments += " -Unattended";
        }

        // Windows PowerShell 5.1 on older servers doesn't offer TLS 1.2 by default, and GitHub requires it (3072 = Tls12).
        // The script is ASCII, so hashing the downloaded text as UTF-8 gives back the hash of the file itself.
        return "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; " +
               $"$s = Invoke-RestMethod 'https://github.com/{Repository}/releases/download/v{Version}/install-broker.ps1'; " +
               $"if ((Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s)))).Hash -ne '{ScriptSha256}') " +
               "{ throw 'install-broker.ps1 is not the one this SHIP portal expects, so it was not run.' }; " +
               $"& ([scriptblock]::Create($s)) {arguments}";
    }

    /// <summary>How the version a broker reports in its hello compares with <see cref="Version"/>.</summary>
    public BrokerVersionStatus Compare(string? brokerVersion)
    {
        if (!IsConfigured || string.IsNullOrWhiteSpace(brokerVersion))
        {
            return BrokerVersionStatus.Unknown;
        }

        // .NET adds the commit to the informational version ("1.2.3+abc123").
        var reported = brokerVersion.Split('+')[0].Trim();
        if (string.Equals(reported, Version, StringComparison.OrdinalIgnoreCase))
        {
            return BrokerVersionStatus.Current;
        }

        if (TryParse(reported, out var brokerCore, out var brokerPrerelease) && TryParse(Version, out var expectedCore, out var expectedPrerelease))
        {
            var order = brokerCore.CompareTo(expectedCore);
            if (order == 0)
            {
                order = ComparePrerelease(brokerPrerelease, expectedPrerelease);
            }

            if (order == 0)
            {
                return BrokerVersionStatus.Current;
            }

            if (order > 0)
            {
                return BrokerVersionStatus.Newer;
            }
        }

        return BrokerVersionStatus.UpdateAvailable;
    }

    private static bool TryParse(string text, [NotNullWhen(true)] out System.Version? core, out string[] prerelease)
    {
        prerelease = [];
        core = null;
        if (!VersionPattern().IsMatch(text))
        {
            return false;
        }

        var dash = text.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            prerelease = text[(dash + 1)..].Split('.');
        }

        return System.Version.TryParse(dash >= 0 ? text[..dash] : text, out core);
    }

    /// <summary>
    /// SemVer 2.0 precedence of two prerelease tags: a release (no tag) sorts after its prereleases, identifiers are compared
    /// left to right, numeric ones by value and below alphanumeric ones, others in ASCII order, and a longer tag whose start
    /// is equal sorts after the shorter one (1.2.3-rc.1 &lt; 1.2.3-rc.2 &lt; 1.2.3-rc.10 &lt; 1.2.3).
    /// </summary>
    internal static int ComparePrerelease(string[] left, string[] right)
    {
        if (left.Length == 0 || right.Length == 0)
        {
            return right.Length.CompareTo(left.Length);
        }

        for (var i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            var leftNumeric = left[i].All(char.IsAsciiDigit);
            var rightNumeric = right[i].All(char.IsAsciiDigit);
            var order = (leftNumeric, rightNumeric) switch
            {
                (true, true) => left[i].TrimStart('0').Length != right[i].TrimStart('0').Length
                    ? left[i].TrimStart('0').Length.CompareTo(right[i].TrimStart('0').Length)
                    : string.CompareOrdinal(left[i].TrimStart('0'), right[i].TrimStart('0')),
                (true, false) => -1,
                (false, true) => 1,
                _ => string.CompareOrdinal(left[i], right[i]),
            };
            if (order != 0)
            {
                return Math.Sign(order);
            }
        }

        return left.Length.CompareTo(right.Length);
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();

    [GeneratedRegex("^[0-9A-Fa-f]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex HashPattern();

    [GeneratedRegex(@"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex RepositoryPattern();
}

internal enum BrokerVersionStatus
{
    /// <summary>This portal wasn't built from a release, or the broker didn't say.</summary>
    Unknown,

    Current,

    /// <summary>The broker is older than this portal's release, or a build that isn't from a release.</summary>
    UpdateAvailable,

    /// <summary>The broker is from a newer release than this portal.</summary>
    Newer,
}
