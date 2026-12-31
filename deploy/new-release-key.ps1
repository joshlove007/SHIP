#Requires -Version 7.2
<#
.SYNOPSIS
Makes the two release signing keys that brokers use to check a SHIP release before they update themselves.

.DESCRIPTION
Run this once, on your own computer (never on the NAS or a domain controller), in PowerShell 7. It makes two ECDSA P-256
key pairs: the release key, which the release workflow signs with, and a spare, kept offline for when the release key has
to be replaced. Nothing is sent anywhere unless you add -SetGitHubSecret.

It writes the two private keys to a new folder (-OutputFolder) that only you can read, and prints only the two public
keys, ready to paste into src/Ship.Broker.Core/Updates/ReleaseKeys.cs. Then:

  1. Store release-key.pem as the GitHub Actions secret BROKER_SIGNING_KEY in the "release" environment of the repository
     (-SetGitHubSecret does this with the GitHub CLI, without the key ever showing on screen).
  2. Store both private keys in your password manager. The spare is never put on GitHub.
  3. Delete the folder.

See "Release signing keys" in docs/development.md.

.PARAMETER OutputFolder
Where the private keys go. It must not exist yet. Default: a "ship-release-keys" folder in your user profile.

.PARAMETER SetGitHubSecret
Also stores the release key as BROKER_SIGNING_KEY in the "release" environment of -Repository, with "gh secret set". The
GitHub CLI must be installed and signed in as someone who can change the repository's secrets.

.PARAMETER Repository
The repository for -SetGitHubSecret. Default: joshlove007/SHIP.

.EXAMPLE
pwsh ./deploy/new-release-key.ps1 -SetGitHubSecret
#>
[CmdletBinding()]
param(
    [string] $OutputFolder = (Join-Path $HOME 'ship-release-keys'),
    [switch] $SetGitHubSecret,
    [ValidatePattern('^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$')]
    [string] $Repository = 'joshlove007/SHIP'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (Test-Path -LiteralPath $OutputFolder) {
    throw "$OutputFolder already exists. Choose a new folder, so no older key is overwritten."
}

# A folder only the current user can open, before anything secret is written to it.
$folder = New-Item -ItemType Directory -Path $OutputFolder
if ($IsWindows) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($me)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $inherit, 'None', 'Allow')))
    Set-Acl -LiteralPath $folder.FullName -AclObject $security
}
else {
    chmod 700 $folder.FullName
}

function New-KeyPair([string] $Name) {
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    try {
        $path = Join-Path $folder.FullName "$Name.pem"
        [IO.File]::WriteAllText($path, $key.ExportPkcs8PrivateKeyPem())
        if (-not $IsWindows) { chmod 600 $path }
        $id = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($key.ExportSubjectPublicKeyInfo())).Substring(0, 16).ToLowerInvariant()
        [pscustomobject]@{ Name = $Name; Path = $path; PublicKey = $key.ExportSubjectPublicKeyInfoPem(); Id = $id }
    }
    finally {
        $key.Dispose()
    }
}

$release = New-KeyPair 'release-key'
$spare = New-KeyPair 'spare-key'

if ($SetGitHubSecret) {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw 'The GitHub CLI (gh) is not installed. Store release-key.pem as BROKER_SIGNING_KEY by hand instead.'
    }

    # The key goes to gh on standard input, so it is never in a command line or on screen.
    Get-Content -LiteralPath $release.Path -Raw | gh secret set BROKER_SIGNING_KEY --env release --repo $Repository
    if ($LASTEXITCODE -ne 0) { throw 'gh could not store the secret. Store release-key.pem as BROKER_SIGNING_KEY by hand instead.' }
    Write-Host "Stored the release key as BROKER_SIGNING_KEY in the release environment of $Repository."
}

Write-Host ''
Write-Host "The private keys are in $($folder.FullName). Put both in your password manager, then delete the folder."
Write-Host ''
Write-Host 'Paste these two public keys into ReleaseKeys.Pinned in src/Ship.Broker.Core/Updates/ReleaseKeys.cs:'
Write-Host ''
foreach ($pair in @($release, $spare)) {
    Write-Host "        // $($pair.Name), key id $($pair.Id)"
    Write-Host '        """'
    foreach ($line in ($pair.PublicKey.Trim() -split "`n")) { Write-Host "        $($line.TrimEnd())" }
    Write-Host '        """,'
}
