<#
.SYNOPSIS
Installs, upgrades or removes the SHIP broker on a domain controller.

.DESCRIPTION
Run this from an elevated PowerShell window (Windows PowerShell 5.1 or PowerShell 7) on the domain controller. The SHIP
setup page shows a one-line command that downloads this script from the GitHub release and runs it with the right
values; you can also run it yourself.

Installing or upgrading:
  1. downloads ship-broker.exe for -Version from the GitHub release over HTTPS (or copies -Source),
  2. refuses to go on unless its SHA-256 matches -Sha256,
  3. checks its GitHub artifact attestation when the GitHub CLI (gh) is installed and signed in,
  4. installs it to a new "%ProgramFiles%\SHIP Broker" folder every time: the old folder is moved aside to
     "SHIP Broker.previous" (or "SHIP Broker.untrusted-<time>" when someone other than SYSTEM or Administrators owns or
     can change something in it), never reused (settings are kept, they're in ProgramData),
  5. creates or updates the "SHIP Broker" service (automatic, delayed start, restarts after a failure),
  6. pairs it with the portal when -Token is given, starts it and waits until it has connected.

-Uninstall removes the service, the broker's channel certificate and the program files. The settings in
"C:\ProgramData\SHIP Broker" (policy.json, the mail password) are kept unless you add -RemoveData.

Running it again is safe. Add -WhatIf to see what it would do without changing anything.

.PARAMETER Token
The pairing token from the SHIP setup page (starts with SHIP1.). Leave it out to upgrade a broker that is already paired.

.PARAMETER Version
The SHIP release to install, for example 1.2.3.

.PARAMETER Sha256
The SHA-256 of that release's ship-broker.exe, as shown on the setup page or in the release's SHA256SUMS file.

.PARAMETER Source
Install from this ship-broker.exe instead of downloading it, for servers without internet access. It is still checked
against -Sha256.

.PARAMETER Repository
The GitHub repository the release comes from. Default: joshlove007/SHIP.

.PARAMETER SkipAttestation
Don't check the GitHub artifact attestation even if gh is available. The SHA-256 check still applies.

.PARAMETER Uninstall
Removes the broker instead of installing it.

.PARAMETER RemoveData
With -Uninstall, also deletes "C:\ProgramData\SHIP Broker" (pairing, policy.json and the stored mail password).

.PARAMETER Unattended
Ends PowerShell with exit code 1 when something fails, even when this runs as a script block. The setup page's "Install it
for me" adds it, because it runs this over WinRM and can only tell a failure by the exit code. Leave it out when you paste
the command into a console: exit would close the window.

.EXAMPLE
.\install-broker.ps1 -Token SHIP1.eyJ1cmwiOi... -Version 1.2.3 -Sha256 0123...cdef

.EXAMPLE
.\install-broker.ps1 -Version 1.2.4 -Sha256 89ab...4567 -WhatIf

.EXAMPLE
.\install-broker.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Install')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'An interactive installer talks to the person running it.')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [string] $Token,

    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$')]
    [string] $Version,

    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f]{64}$')]
    [string] $Sha256,

    [Parameter(ParameterSetName = 'Install')]
    [string] $Source,

    [Parameter(ParameterSetName = 'Install')]
    [ValidatePattern('^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$')]
    [string] $Repository = 'joshlove007/SHIP',

    [Parameter(ParameterSetName = 'Install')]
    [switch] $SkipAttestation,

    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)]
    [switch] $Uninstall,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch] $RemoveData,

    [switch] $Unattended
)

# This usually runs as a script block pasted into a console, where exit would close the window. So failures throw, the
# message says what happened and what to do next, and only a script run from a file (or with -Unattended) reports them
# with an exit code.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dryRun = [bool]$WhatIfPreference
$runAsFile = [bool]$MyInvocation.MyCommand.Path

# Windows PowerShell's CimCmdlets module defines aliases when it loads, which -WhatIf would otherwise report.
$WhatIfPreference = $false
Import-Module CimCmdlets
$WhatIfPreference = $dryRun

$ServiceName = 'SHIP Broker'
$EventSource = 'SHIP Broker'
$CertificateName = 'SHIP Broker channel'
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$InstallDir = [IO.Path]::Combine($programFiles, 'SHIP Broker')
$ExePath = [IO.Path]::Combine($InstallDir, 'ship-broker.exe')
$DataDir = [IO.Path]::Combine($env:ProgramData, 'SHIP Broker')

# Event IDs 3100 to 3199 belong to the installer (listed in docs/broker.md).
$EventInstalled = 3101
$EventUpgraded = 3102
$EventHashMismatch = 3103
$EventAttestationFailed = 3104
$EventUninstalled = 3105
$UpdateTaskName = 'SHIP Broker update'
$EventUntrustedFolder = 3106

# Who may own or change anything in the install folder: SYSTEM, Administrators and TrustedInstaller.
$TrustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Rights that let someone change a file or folder, its permissions or its owner (plus GENERIC_WRITE and GENERIC_ALL).
$ChangeRights = [int64][Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x50000000

function Write-Step([string] $Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

function Write-Ok([string] $Text) { Write-Host "    $Text" -ForegroundColor Green }

function Write-Info([string] $Text) { Write-Host "    $Text" }

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        return (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    finally {
        $identity.Dispose()
    }
}

function Get-CurrentUserName {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        return $identity.Name
    }
    finally {
        $identity.Dispose()
    }
}

# "1.2.3+abc" (what .NET puts in the product version) to "1.2.3".
function Get-VersionCore([string] $Text) {
    if (-not $Text) { return $null }
    return $Text.Split('+')[0].Trim()
}

function Get-InstalledVersion {
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }
    return Get-VersionCore (Get-Item -LiteralPath $ExePath).VersionInfo.ProductVersion
}

function Get-Sha256([string] $Path) {
    # Not Get-FileHash: in Windows PowerShell it is a script function that -WhatIf stops from reading the file.
    $stream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
        $stream.Dispose()
    }
}

# Runs a program and returns its exit code and output, without Windows PowerShell turning its stderr into errors.
function Invoke-Native([string] $FilePath, [string[]] $Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $FilePath @Arguments 2>&1 | ForEach-Object {
                if ($_ -is [Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" }
            } | Where-Object { $_.Trim() -and $_ -ne 'System.Management.Automation.RemoteException' })
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

function Write-BrokerEvent([int] $Id, [string] $Message, [string] $Level = 'Information') {
    if ($dryRun) { return }
    try {
        if (-not [Diagnostics.EventLog]::SourceExists($EventSource)) {
            $creation = New-Object Diagnostics.EventSourceCreationData($EventSource, 'Application')
            # The same message file the broker registers, so Event Viewer shows the text.
            $messageFile = [IO.Path]::Combine($env:SystemRoot, 'Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll')
            if (Test-Path -LiteralPath $messageFile) { $creation.MessageResourceFile = $messageFile }
            [Diagnostics.EventLog]::CreateEventSource($creation)
        }
        [Diagnostics.EventLog]::WriteEntry($EventSource, $Message, $Level, $Id)
    }
    catch {
        Write-Verbose "Couldn't write to the Application event log: $($_.Exception.Message)"
    }
}

# Why the install folder can't be trusted, or $null: a link, something in it owned by anyone but SYSTEM, Administrators
# or TrustedInstaller, or an ACL that lets anyone else change, delete, re-permission or take over something in it.
# Permissions are never repaired: a handle opened before the repair keeps its access, so an untrusted folder is replaced.
# Anything that can't be checked (a folder that can't be listed, a file that vanishes mid-walk) makes it untrusted.
function Get-UntrustedReason([string] $Path) {
    $current = $Path
    try {
        $pending = New-Object 'System.Collections.Generic.Queue[string]'
        $pending.Enqueue($Path)
        while ($pending.Count -gt 0) {
            $current = $pending.Dequeue()
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "$current is a link" }

            try {
                $acl = Get-Acl -LiteralPath $current -ErrorAction Stop
            }
            catch {
                return "the permissions of $current can't be read"
            }

            $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($TrustedSids -notcontains $owner) { return "$current is owned by $owner" }
            foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
                # Inherit-only entries (such as CREATOR OWNER) don't apply to the folder itself; what they give children is
                # checked on the children.
                if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
                if (([int64]$rule.FileSystemRights -band $ChangeRights) -eq 0) { continue }
                if ($TrustedSids -contains $rule.IdentityReference.Value) { continue }
                return "$($rule.IdentityReference.Value) can change $current"
            }

            if ($item.PSIsContainer) {
                foreach ($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)) { $pending.Enqueue($child.FullName) }
            }
        }

        return $null
    }
    catch {
        return "$current couldn't be checked ($($_.Exception.Message))"
    }
}

# The folder's ACL: owned by Administrators, nothing inherited, SYSTEM and Administrators full control, users read and run.
function Lock-InstallDirectory {
    $administrators = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
    $users = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($administrators)
    $security.SetAccessRuleProtection($true, $false)
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($system, 'FullControl', $inherit, $none, $allow)))
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($administrators, 'FullControl', $inherit, $none, $allow)))
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', $inherit, $none, $allow)))
    Set-Acl -LiteralPath $InstallDir -AclObject $security
}

# Renames a folder, retrying for a moment while a service that just stopped lets go of it.
function Rename-WithRetry([string] $Path, [string] $NewPath) {
    for ($attempt = 1; ; $attempt++) {
        try {
            Rename-Item -LiteralPath $Path -NewName ([IO.Path]::GetFileName($NewPath)) -ErrorAction Stop
            return
        }
        catch {
            if ($attempt -ge 10) { throw }
            Start-Sleep -Seconds 1
        }
    }
}

# Moves the current install folder out of the way; every install gets a new folder, because no check of the old one can
# prove nobody holds a handle that lets them change it later. SHIP's own folder becomes "SHIP Broker.previous" (an older
# one there is deleted first; it passed the same check, so it holds no links for the delete to follow). A folder that
# fails Get-UntrustedReason becomes "SHIP Broker.untrusted-<time>" and is kept for a look (event 3106). Returns where it
# went and whether it can be trusted, or $null when there was no folder.
function Move-InstallDirectoryAside($Folder) {
    if (-not $Folder.Exists) { return $null }

    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $reason = $Folder.Reason
    if ($reason) {
        $aside = "$InstallDir.untrusted-$stamp"
        Write-Warning "$InstallDir can't be trusted ($reason). It is moved to $aside and not used again."
    }
    else {
        $aside = "$InstallDir.previous"
        if (Test-Path -LiteralPath $aside) {
            $removed = $false
            if (-not (Get-UntrustedReason $aside)) {
                try {
                    Remove-Item -LiteralPath $aside -Recurse -Force -ErrorAction Stop
                    $removed = $true
                }
                catch {
                    $removed = $false
                }
            }
            if (-not $removed) { $aside = "$InstallDir.previous-$stamp" }
        }
    }

    try {
        Rename-WithRetry $InstallDir $aside
    }
    catch {
        if ($reason) {
            Write-BrokerEvent -Id $EventUntrustedFolder -Message "$InstallDir can't be trusted ($reason) and couldn't be moved aside, so $(Get-CurrentUserName) couldn't install the SHIP broker: $($_.Exception.Message)" -Level Warning
        }
        throw ("$InstallDir couldn't be moved aside to install a new copy, because something still has it open: $($_.Exception.Message) " +
            'Nothing was installed. Restart this server and run this command again.')
    }

    if ($reason) {
        Write-BrokerEvent -Id $EventUntrustedFolder -Message "$InstallDir couldn't be trusted ($reason), so $(Get-CurrentUserName)'s install moved it to $aside and created a new one." -Level Warning
        Write-Info "Moved the untrusted folder to $aside. Look at it, then delete it."
    }
    else {
        Write-Info "Moved the current folder to $aside (for a manual rollback)."
    }

    return [pscustomobject]@{ Path = $aside; Trusted = -not $reason }
}

# Whether the current install folder exists and why it can't be trusted ($null Reason: it can), checked before anything is
# changed. It decides what the folder is renamed to, and whether a failed install may start the service from it again.
function Get-InstallDirectoryState {
    if (-not (Test-Path -LiteralPath $InstallDir)) { return [pscustomobject]@{ Exists = $false; Reason = $null } }
    return [pscustomobject]@{ Exists = $true; Reason = (Get-UntrustedReason $InstallDir) }
}

# A brand-new install folder, created where only administrators can create folders (Program Files) and locked down before
# anything is written to it: an object no handle opened earlier can reach.
function New-InstallDirectory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if ($PSCmdlet.ShouldProcess($InstallDir, 'Create a new, locked-down folder')) {
        New-Item -ItemType Directory -Path $InstallDir | Out-Null
        Lock-InstallDirectory
    }
}

# After a failed install that published nothing: removes the new folder and puts SHIP's previous folder back. The service
# is started again (if it was running) only when the folder now at InstallDir is known to be trusted: SHIP's previous
# folder was renamed back, or the folder passed Get-UntrustedReason before it couldn't be moved. Otherwise (untrusted, not
# checked, or not put back) the service is left stopped and disabled, so it can't run from that folder.
function Restore-PreviousInstall($Aside, $Folder, [bool] $Created, [bool] $WasRunning) {
    $why = $null
    try {
        if ($Created -and (Test-Path -LiteralPath $InstallDir)) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction Stop
        }
        if ($Aside) {
            if (-not $Aside.Trusted) {
                $why = "$InstallDir couldn't be trusted, so it stays at $($Aside.Path)."
            }
            elseif (Test-Path -LiteralPath $InstallDir) {
                $why = "$InstallDir is there again, so the previous folder couldn't be put back from $($Aside.Path)."
            }
            else {
                Rename-WithRetry $Aside.Path $InstallDir
                Write-Info 'Put the previous folder back.'
            }
        }
        elseif (-not $Folder) {
            $why = "$InstallDir wasn't checked before the install failed."
        }
        elseif ($Folder.Reason) {
            $why = "$InstallDir can't be trusted ($($Folder.Reason)) and couldn't be moved aside."
        }
        elseif (-not $Folder.Exists -and (Test-Path -LiteralPath $InstallDir)) {
            $why = "$InstallDir appeared during the install and wasn't checked."
        }
    }
    catch {
        $why = "The previous folder couldn't be put back ($($_.Exception.Message))."
    }

    if ($why) {
        Disable-BrokerStart $why
        return
    }
    if ($WasRunning -and (Test-Path -LiteralPath $ExePath)) {
        try {
            Start-Service -Name $ServiceName -ErrorAction Stop
            Write-Info 'Started the previous broker again.'
        }
        catch {
            Write-Warning "Couldn't start the previous broker again: $($_.Exception.Message). Start the SHIP Broker service."
        }
    }
}

# Keeps the service from running from a folder that can't be trusted, not even after a restart: stops it and sets its start
# type to Disabled. A successful install sets it back to automatic (delayed) start.
function Disable-BrokerStart([string] $Why) {
    $recover = "After restarting this server, run the install command again: it moves $InstallDir aside (or delete or rename " +
        'that folder yourself first) and turns the service back on.'
    $message = "$Why The SHIP Broker service is stopped and disabled so it can't start from that folder. $recover"
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        try {
            $result = Invoke-Native ([IO.Path]::Combine($env:SystemRoot, 'System32\sc.exe')) @('config', $ServiceName, 'start=', 'disabled')
            if ($result.ExitCode -ne 0) { throw "sc.exe config failed: $($result.Output -join ' ')" }
            Invoke-BrokerStop
        }
        catch {
            $message = "$Why The SHIP Broker service couldn't be stopped and disabled ($($_.Exception.Message)). Stop it and set " +
                "its startup type to Disabled in services.msc before restarting this server. $recover"
        }
    }
    else {
        $message = "$Why $recover"
    }
    Write-Warning $message
    Write-BrokerEvent -Id $EventUntrustedFolder -Message "$(Get-CurrentUserName)'s SHIP broker install failed. $message" -Level Warning
}

function Invoke-BrokerStop {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $service -or $service.Status -eq 'Stopped') { return }
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop the service')) {
        Write-Info 'Stopping the SHIP Broker service...'
        Stop-Service -Name $ServiceName -Force
        (Get-Service -Name $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
}

# Moves a file that a service that just stopped may still hold open for a moment.
function Move-WithRetry([string] $From, [string] $To) {
    for ($attempt = 1; ; $attempt++) {
        try {
            Move-Item -LiteralPath $From -Destination $To -Force
            return
        }
        catch [System.IO.IOException] {
            if ($attempt -ge 10) { throw }
            Start-Sleep -Seconds 1
        }
    }
}

# Event messages from the broker start with "Category: ..." and "EventId: ..." lines; the last line is the message.
function Get-LastLine([string] $Message) {
    $lines = @("$Message" -split "`r?`n" | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0) { return '' }
    return $lines[$lines.Count - 1].Trim()
}

# Waits for "Connected to the SHIP portal" (event 2001) after $Since, and explains what went wrong if it doesn't come.
function Wait-BrokerConnected([datetime] $Since, [int] $TimeoutSeconds = 90) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastProblem = $null
    while ((Get-Date) -lt $deadline) {
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $EventSource; StartTime = $Since } -ErrorAction SilentlyContinue)
        }
        catch {
            $events = @()
        }

        if ($events | Where-Object { $_.Id -eq 2001 }) {
            return [pscustomobject]@{ Connected = $true; Reason = $null }
        }

        $fatal = $events | Where-Object { $_.Id -eq 3001 -or $_.Id -eq 3003 } | Select-Object -First 1
        if ($fatal) {
            return [pscustomobject]@{ Connected = $false; Reason = "event $($fatal.Id): $(Get-LastLine $fatal.Message)" }
        }

        $problem = $events | Where-Object { $_.Level -le 3 } | Select-Object -First 1
        if ($problem) { $lastProblem = "event $($problem.Id): $(Get-LastLine $problem.Message)" }

        $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $service -or $service.Status -eq 'Stopped') {
            $reason = 'the service stopped'
            if ($lastProblem) { $reason = "the service stopped ($lastProblem)" }
            return [pscustomobject]@{ Connected = $false; Reason = $reason }
        }

        Start-Sleep -Seconds 2
    }

    $reason = "no connection within $TimeoutSeconds seconds"
    if ($lastProblem) { $reason = "$reason; the latest warning was $lastProblem" }
    return [pscustomobject]@{ Connected = $false; Reason = $reason }
}

function Test-Attestation([string] $Path, [string] $Repository, [string] $Version, [bool] $Skip) {
    if ($Skip) {
        Write-Info 'Skipped the GitHub attestation check (-SkipAttestation). The SHA-256 check above still applies.'
        return
    }

    $gh = Get-Command gh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $gh) {
        Write-Info 'The GitHub CLI (gh) isn''t installed, so the attestation wasn''t checked. That check is optional; the SHA-256 check above is what matters.'
        return
    }

    if ((Invoke-Native $gh.Source @('auth', 'status')).ExitCode -ne 0) {
        Write-Info 'gh is installed but not signed in (gh auth login), so the attestation wasn''t checked. The SHA-256 check above still applies.'
        return
    }

    $result = Invoke-Native $gh.Source @('attestation', 'verify', $Path, '--repo', $Repository,
        '--signer-workflow', "$Repository/.github/workflows/release.yml", '--source-ref', "refs/tags/v$Version")
    if ($result.ExitCode -eq 0) {
        Write-Ok "Attestation verified: built by the release workflow of $Repository from tag v$Version."
        return
    }

    $details = ($result.Output | Select-Object -Last 5) -join [Environment]::NewLine
    Write-BrokerEvent -Id $EventAttestationFailed -Message "Refused to install SHIP broker $Version for $(Get-CurrentUserName): its GitHub attestation didn't verify." -Level Warning
    throw ("The GitHub attestation for ship-broker.exe didn't verify, so nothing was installed. gh said:" +
        [Environment]::NewLine + $details + [Environment]::NewLine +
        'If gh can''t reach GitHub from this server, run this again with -SkipAttestation (the SHA-256 check still applies).')
}

function Show-Signature([string] $Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    switch ("$($signature.Status)") {
        'Valid' { Write-Ok "Authenticode signature: $($signature.SignerCertificate.Subject)" }
        'NotSigned' { Write-Info 'Not Authenticode-signed (SHIP has no code-signing certificate yet); the SHA-256 check is what vouches for it.' }
        default { Write-Warning "Authenticode signature status: $($signature.Status). $($signature.StatusMessage)" }
    }
}

# An update from the portal that a manual install replaces: its one-off task and an unfinished update.json would otherwise
# carry on after the next reboot, against the broker installed here.
function Clear-PortalUpdate {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $schtasks = [IO.Path]::Combine($env:SystemRoot, 'System32\schtasks.exe')
    if ((Invoke-Native $schtasks @('/Query', '/TN', $UpdateTaskName)).ExitCode -eq 0 -and
        $PSCmdlet.ShouldProcess($UpdateTaskName, 'Delete the scheduled task of an earlier update from the portal')) {
        $null = Invoke-Native $schtasks @('/Delete', '/TN', $UpdateTaskName, '/F')
        Write-Info "Deleted the '$UpdateTaskName' scheduled task an earlier update left."
    }

    $state = [IO.Path]::Combine($DataDir, 'update.json')
    if (Test-Path -LiteralPath $state -PathType Leaf) {
        $step = $null
        try { $step = (Get-Content -LiteralPath $state -Raw | ConvertFrom-Json).step } catch { }
        if ($step -ne 'Finished' -and $PSCmdlet.ShouldProcess($state, 'Remove an unfinished update from the portal')) {
            Remove-Item -LiteralPath $state -Force
            Write-Info 'Removed an unfinished update from the portal; this install takes its place.'
        }
    }
}

function Install-Broker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string] $Token, [string] $Version, [string] $Sha256, [string] $Source, [string] $Repository, [bool] $SkipAttestation)

    if ($Token -and $Token -cnotmatch '^SHIP1\.[A-Za-z0-9_-]+$') {
        throw 'That -Token isn''t a SHIP pairing token. Copy the whole command from the SHIP setup page again.'
    }

    $expected = $Sha256.ToLowerInvariant()
    $installed = Get-InstalledVersion
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($installed -and $installed -ne $Version) {
        Write-Step "Upgrading the SHIP broker from $installed to $Version"
    }
    elseif ($installed) {
        Write-Step "SHIP broker $Version is already installed; checking it and the service"
    }
    else {
        Write-Step "Installing SHIP broker $Version"
    }

    Clear-PortalUpdate

    # 1. Stop the broker, move the current folder aside and create a new, locked-down one; get the exe into it, then check
    # exactly the bytes that will run. Until the new exe is in place, any failure puts the previous install back.
    $staging = [IO.Path]::Combine($InstallDir, 'ship-broker.exe.download')
    $candidate = $null
    $wasRunning = [bool]($service -and $service.Status -eq 'Running')
    $folder = $null
    $aside = $null
    $touched = $false
    $created = $false
    $published = $false
    try {
        if ($Source) {
            $resolved = (Resolve-Path -LiteralPath $Source).ProviderPath
            Write-Info "Using $resolved"
            if ($PSCmdlet.ShouldProcess($InstallDir, "Move the current folder aside, create a new one and copy $resolved into it")) {
                $touched = $true
                $folder = Get-InstallDirectoryState
                Invoke-BrokerStop
                $aside = Move-InstallDirectoryAside $folder
                New-InstallDirectory
                $created = $true
                Copy-Item -LiteralPath $resolved -Destination $staging
                $candidate = $staging
            }
            else {
                # Reading isn't a change, so a dry run still checks the file.
                $candidate = $resolved
            }
        }
        else {
            $url = "https://github.com/$Repository/releases/download/v$Version/ship-broker.exe"
            if ($PSCmdlet.ShouldProcess($InstallDir, "Move the current folder aside, create a new one and download $url into it")) {
                $touched = $true
                $folder = Get-InstallDirectoryState
                Invoke-BrokerStop
                $aside = Move-InstallDirectoryAside $folder
                New-InstallDirectory
                $created = $true
                Write-Info "Downloading $url"
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                try {
                    Invoke-WebRequest -Uri $url -OutFile $staging -UseBasicParsing
                }
                catch {
                    Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue
                    throw "Couldn't download $url ($($_.Exception.Message)). Check that this server can reach github.com over HTTPS, or download ship-broker.exe elsewhere and run this again with -Source <path>."
                }
                $candidate = $staging
            }
        }

        # The staging file is complete and closed, in a folder only SYSTEM and Administrators can change, so the bytes checked
        # here are the bytes that run.
        Write-Step 'Checking ship-broker.exe'
        if ($candidate) {
            $actual = Get-Sha256 $candidate
            if ($actual -ne $expected) {
                if ($candidate -eq $staging) { Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue }
                Write-BrokerEvent -Id $EventHashMismatch -Message "Refused to install SHIP broker $Version for $(Get-CurrentUserName): ship-broker.exe has SHA-256 $actual, expected $expected." -Level Warning
                throw ("ship-broker.exe doesn't match the expected SHA-256, so nothing was installed." + [Environment]::NewLine +
                    "  expected $expected" + [Environment]::NewLine +
                    "  got      $actual" + [Environment]::NewLine +
                    'The download may have been damaged or changed on the way, or the file and the hash belong to different releases. ' +
                    'Try again; if it keeps happening, don''t install it, and compare with SHA256SUMS on the release page.')
            }
            Write-Ok "SHA-256 matches: $actual"
            Show-Signature $candidate
            try {
                Test-Attestation -Path $candidate -Repository $Repository -Version $Version -Skip $SkipAttestation
            }
            catch {
                if ($candidate -eq $staging) { Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue }
                throw
            }
        }
        else {
            Write-Info "Dry run: the download would be checked against SHA-256 $expected and its GitHub attestation."
        }

        # 2. Put the new, just-checked exe in place, in the new folder.
        Write-Step 'Installing the service'
        if ($PSCmdlet.ShouldProcess($ExePath, 'Install ship-broker.exe (the previous folder is kept as SHIP Broker.previous)')) {
            Move-WithRetry $staging $ExePath
            $published = $true
            Write-Ok "Installed $ExePath"
        }
    }
    catch {
        if ($touched -and -not $published -and -not $dryRun) {
            Restore-PreviousInstall -Aside $aside -Folder $folder -Created $created -WasRunning $wasRunning
        }
        throw
    }

    # 3. Create or update the service.
    $description = 'Performs directory changes for the SHIP portal after verifying the requester.'
    $binaryPath = '"' + $ExePath + '"'
    if (-not $service) {
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Create the service (runs as LocalSystem)')) {
            New-Service -Name $ServiceName -BinaryPathName $binaryPath -DisplayName $ServiceName -Description $description -StartupType Automatic | Out-Null
            Write-Ok 'Created the SHIP Broker service.'
        }
    }
    elseif ($PSCmdlet.ShouldProcess($ServiceName, 'Make sure the service runs this exe as LocalSystem')) {
        $wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
        if ($wmi.PathName -ne $binaryPath -or $wmi.StartName -ne 'LocalSystem') {
            $change = Invoke-CimMethod -InputObject $wmi -MethodName Change -Arguments @{ PathName = $binaryPath; StartName = 'LocalSystem'; StartPassword = '' }
            if ($change.ReturnValue -ne 0) { throw "Couldn't update the SHIP Broker service (Win32_Service.Change returned $($change.ReturnValue))." }
        }
        Write-Ok 'The SHIP Broker service exists.'
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, 'Set automatic (delayed) start, the description, and restart after a failure (5 s, 30 s, 60 s)')) {
        $settings = @(
            , @('config', $ServiceName, 'start=', 'delayed-auto')
            , @('description', $ServiceName, $description)
            , @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
            , @('failureflag', $ServiceName, '1')
        )
        foreach ($arguments in $settings) {
            $result = Invoke-Native ([IO.Path]::Combine($env:SystemRoot, 'System32\sc.exe')) $arguments
            if ($result.ExitCode -ne 0) { throw "sc.exe $($arguments[0]) failed: $($result.Output -join ' ')" }
        }
        Write-Ok 'Starts automatically (delayed) and restarts after a failure.'
    }

    # 4. Pair, if a token was given. The token is never printed.
    $paired = Test-Path -LiteralPath ([IO.Path]::Combine($DataDir, 'broker.json'))
    if ($Token) {
        Write-Step 'Pairing with the SHIP portal'
        Invoke-BrokerStop
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Pair with the SHIP portal (ship-broker enroll)')) {
            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $ExePath enroll $Token 2>&1 | ForEach-Object { Write-Info "$_" }
                $enrollExit = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $previous
            }
            if ($enrollExit -ne 0) {
                throw 'Pairing failed (see the message above). The broker is installed: fix the problem and run the same command again, or create a new pairing command on the setup page if this one expired or was already used.'
            }
            $paired = $true
        }
    }

    # 5. Start it and wait for the portal to see it.
    Write-Step 'Starting the broker'
    $connected = $null
    $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Start the service and wait until it connects to the portal')) {
        $since = (Get-Date).AddSeconds(-1)
        if ($current.Status -ne 'Stopped') {
            Restart-Service -Name $ServiceName -Force
        }
        else {
            Start-Service -Name $ServiceName
        }

        if ($paired) {
            Write-Info 'Waiting for the broker to connect to the portal...'
            $connected = Wait-BrokerConnected $since
        }
    }

    if ($installed -and $installed -ne $Version) {
        Write-BrokerEvent -Id $EventUpgraded -Message "SHIP broker upgraded from $installed to $Version by $(Get-CurrentUserName)."
    }
    elseif (-not $installed) {
        Write-BrokerEvent -Id $EventInstalled -Message "SHIP broker $Version installed by $(Get-CurrentUserName)."
    }

    Write-Host ''
    if ($dryRun) {
        Write-Host 'Dry run finished. Nothing was changed.' -ForegroundColor Yellow
    }
    elseif (-not $paired) {
        Write-Host "SHIP broker $Version is installed and running, but isn't paired with a portal yet." -ForegroundColor Yellow
        Write-Host 'Open /setup on your SHIP portal, create a pairing command and run it here.'
    }
    elseif ($connected -and $connected.Connected) {
        Write-Host "Done. SHIP broker $Version is running and connected to the SHIP portal." -ForegroundColor Green
    }
    else {
        Write-Warning "SHIP broker $Version is installed and running, but hasn't connected to the portal: $($connected.Reason)."
        Write-Host 'Check that this server can reach the portal''s channel port, then look at the SHIP Broker events in the Application log.'
    }
}

function Uninstall-Broker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([bool] $RemoveData)

    Write-Step 'Removing the SHIP broker'
    # The one-off task an update from the portal runs (it deletes itself when the update is done).
    $schtasks = [IO.Path]::Combine($env:SystemRoot, 'System32\schtasks.exe')
    if ((Invoke-Native $schtasks @('/Query', '/TN', $UpdateTaskName)).ExitCode -eq 0 -and
        $PSCmdlet.ShouldProcess($UpdateTaskName, 'Delete the scheduled task')) {
        $null = Invoke-Native $schtasks @('/Delete', '/TN', $UpdateTaskName, '/F')
        Write-Ok "Deleted the '$UpdateTaskName' scheduled task."
    }

    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Invoke-BrokerStop
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Delete the service')) {
            $result = Invoke-Native ([IO.Path]::Combine($env:SystemRoot, 'System32\sc.exe')) @('delete', $ServiceName)
            if ($result.ExitCode -ne 0) { throw "sc.exe delete failed: $($result.Output -join ' ')" }
            for ($i = 0; $i -lt 30 -and (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
            Write-Ok 'Deleted the SHIP Broker service.'
        }
    }
    else {
        Write-Info 'There is no SHIP Broker service.'
    }

    # The channel certificate and its non-exportable key. Without them this server can't connect to the portal any more.
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    try {
        $certificates = @($store.Certificates | Where-Object { $_.FriendlyName -eq $CertificateName })
    }
    finally {
        $store.Close()
    }

    if ($certificates.Count -eq 0) {
        Write-Info "There is no '$CertificateName' certificate."
    }
    foreach ($certificate in $certificates) {
        if ($PSCmdlet.ShouldProcess("LocalMachine\My\$($certificate.Thumbprint)", "Remove the '$CertificateName' certificate and its private key")) {
            try {
                $key = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($certificate)
                if ($key -is [Security.Cryptography.ECDsaCng]) { $key.Key.Delete() }
            }
            catch {
                Write-Warning "Couldn't delete the private key of certificate $($certificate.Thumbprint): $($_.Exception.Message)"
            }
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            try {
                $store.Remove($certificate)
            }
            finally {
                $store.Close()
            }
            Write-Ok "Removed certificate $($certificate.Thumbprint)."
        }
    }

    if (Test-Path -LiteralPath $InstallDir) {
        $reason = Get-UntrustedReason $InstallDir
        if ($reason) {
            Write-Warning "$InstallDir wasn't deleted: it can't be trusted ($reason). Look at it, then delete it yourself."
        }
        elseif ($PSCmdlet.ShouldProcess($InstallDir, 'Delete the program files')) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force
            Write-Ok "Deleted $InstallDir"
        }
    }
    else {
        Write-Info "$InstallDir doesn't exist."
    }

    # Earlier installs kept for a rollback go too, and so do an update's folders (staged, updater, failed); folders moved
    # aside because they couldn't be trusted are left for a look.
    $parent = [IO.Path]::GetDirectoryName($InstallDir)
    $name = [IO.Path]::GetFileName($InstallDir)
    foreach ($previous in @(Get-ChildItem -LiteralPath $parent -Directory -Force | Where-Object { $_.Name -like "$name.previous*" -or $_.Name -in @("$name.update", "$name.updater", "$name.failed") })) {
        if (Get-UntrustedReason $previous.FullName) {
            Write-Warning "$($previous.FullName) wasn't deleted: it can't be trusted. Look at it, then delete it yourself."
        }
        elseif ($PSCmdlet.ShouldProcess($previous.FullName, 'Delete the previous install')) {
            Remove-Item -LiteralPath $previous.FullName -Recurse -Force
            Write-Ok "Deleted $($previous.FullName)"
        }
    }
    foreach ($untrusted in @(Get-ChildItem -LiteralPath $parent -Directory -Force | Where-Object { $_.Name -like "$name.untrusted-*" })) {
        Write-Info "Kept $($untrusted.FullName), which an install moved aside because it couldn't be trusted. Look at it, then delete it."
    }

    if (Test-Path -LiteralPath $DataDir) {
        if ($RemoveData) {
            if ($PSCmdlet.ShouldProcess($DataDir, 'Delete the settings (pairing, policy.json, mail password)')) {
                Remove-Item -LiteralPath $DataDir -Recurse -Force
                Write-Ok "Deleted $DataDir"
            }
        }
        else {
            Write-Info "Kept $DataDir (policy.json and the mail password). Add -RemoveData to delete it too."
        }
    }

    $settings = 'kept'
    if ($RemoveData) { $settings = 'deleted' }
    Write-BrokerEvent -Id $EventUninstalled -Message "SHIP broker uninstalled by $(Get-CurrentUserName); its settings were $settings."

    Write-Host ''
    if ($dryRun) {
        Write-Host 'Dry run finished. Nothing was changed.' -ForegroundColor Yellow
    }
    else {
        Write-Host 'The SHIP broker is removed. To pair another one with the portal, delete broker.json from the portal''s config folder and restart the container.' -ForegroundColor Green
    }
}

Write-Host 'SHIP broker installer' -ForegroundColor Cyan
if ($dryRun) {
    Write-Host 'Dry run (-WhatIf): showing what would happen without changing anything.' -ForegroundColor Yellow
}

try {
    if ($PSVersionTable.PSVersion -lt [Version]'5.1') {
        throw 'This needs Windows PowerShell 5.1 or PowerShell 7.'
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'The SHIP broker needs 64-bit Windows.'
    }
    if (-not [Environment]::Is64BitProcess) {
        throw 'This is 32-bit PowerShell. Open the 64-bit Windows PowerShell (or PowerShell 7) as administrator and run this again.'
    }

    if (-not (Test-Elevated)) {
        if (-not $dryRun) {
            throw 'Run this from PowerShell opened with "Run as administrator".'
        }
        Write-Warning 'Not elevated. That''s fine for a dry run, but the real thing needs "Run as administrator".'
    }

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    # DomainRole 4 and 5 are backup and primary domain controllers.
    if ($computer.DomainRole -ge 4) {
        Write-Info "$($computer.Name) is a domain controller for $($computer.Domain)."
    }
    elseif ($PSCmdlet.ParameterSetName -eq 'Install') {
        Write-Warning "$($computer.Name) isn't a domain controller. The broker is meant to run on one (it changes Active Directory as LocalSystem); continuing anyway."
    }

    if ($Uninstall) {
        Uninstall-Broker -RemoveData $RemoveData.IsPresent
    }
    else {
        Install-Broker -Token $Token -Version $Version -Sha256 $Sha256 -Source $Source -Repository $Repository -SkipAttestation $SkipAttestation.IsPresent
    }
}
catch {
    Write-Host ''
    Write-Host $_.Exception.Message -ForegroundColor Red
    if ($runAsFile -or $Unattended) { exit 1 }
}
