#Requires -RunAsAdministrator
<#
.SYNOPSIS
Stages a signed dual-arch Kontext Cowork EDR package and Windows policy keys
in compliance with Anthropic Partner Guide v1.10 (§3.7, §3.8, §3.9).

.EXAMPLE
# Stage 1P or 3P Windows QA against staging:
.\stage-windows.ps1 `
  -ArchivePath .\kontext-cowork-edr.tar.gz `
  -SignaturePath .\kontext-cowork-edr.tar.gz.sig `
  -CloudUrl https://api.staging.kontext.security `
  -EnrolmentTokenFile .\enrolment-token.txt `
  -HostRef host=win11-qa-01

.EXAMPLE
# Remove staged Windows policy keys and files:
.\stage-windows.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [string]$ArchivePath,

    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [string]$SignaturePath,

    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [string]$CloudUrl,

    [Parameter(Mandatory = $true, ParameterSetName = 'Install')]
    [string]$EnrolmentTokenFile,

    [Parameter(Mandatory = $false, ParameterSetName = 'Install')]
    [string]$HostRef = '',

    [Parameter(Mandatory = $false)]
    [string]$PackageDir = 'C:\Program Files\Kontext\cowork-edr',

    [Parameter(Mandatory = $true, ParameterSetName = 'RemoveSensor')]
    [switch]$RemoveSensor,

    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$VendorId = '06a9bcc2a0ed47cb8029fe34a059a5e8'
$PolicyRegPath = 'HKLM:\SOFTWARE\Policies\Claude'
$ClaudeArgsDir = 'C:\Program Files\Claude\edr-integration'
$ClaudeArgsFile = Join-Path $ClaudeArgsDir 'install.args'

$systemDrive = $env:SystemDrive
if (-not $systemDrive) { $systemDrive = 'C:' }
if (-not $PackageDir.StartsWith("$systemDrive\", [System.StringComparison]::OrdinalIgnoreCase) -or
    $PackageDir.Length -le 3 -or $PackageDir.Substring(3) -match '[:/"%''*?<>|\[\]\x00-\x1f]|[. ](\\|$)' -or
    [IO.Path]::GetFullPath($PackageDir) -ne $PackageDir) {
    throw 'PackageDir must be a canonical absolute directory on the system drive.'
}

$trustedSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)
$writeRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'

function Assert-SafeStagePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $current = $Path
    while ($current -and $current.Length -gt 3) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Path component '$current' is a symlink or junction (disallowed by Anthropic §3.7)."
            }
            $acl = Get-Acl -LiteralPath $current
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedSids) {
                throw "Path component '$current' is not owned by an administrator or the system."
            }
            foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq 'Allow' -and
                    -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    ($rule.FileSystemRights -band $writeRights) -and
                    $rule.IdentityReference.Value -notin $trustedSids) {
                    throw "Path component '$current' permits non-administrator writes."
                }
            }
        }
        $parent = Split-Path -Path $current -Parent
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

$stagedArchive = Join-Path $PackageDir 'kontext-cowork-edr.tar.gz'
$stagedSig = Join-Path $PackageDir 'kontext-cowork-edr.tar.gz.sig'
foreach ($target in @($stagedArchive, $stagedSig, $ClaudeArgsFile)) {
    Assert-SafeStagePath -Path $target
    if (Test-Path -LiteralPath $target -PathType Container) {
        throw "Expected a file at '$target'."
    }
}

if ($RemoveSensor) {
    $policy = Get-ItemProperty -LiteralPath $PolicyRegPath
    if ($policy.coworkEDRIntegrationVendor -ne $VendorId -or $policy.coworkEDRIntegration -ne $stagedArchive -or
        -not (Test-Path -LiteralPath $stagedArchive -PathType Leaf) -or -not (Test-Path -LiteralPath $stagedSig -PathType Leaf)) {
        throw 'Stage the signed Kontext package with removal support first.'
    }
    New-ItemProperty -LiteralPath $PolicyRegPath -Name 'coworkEDRIntegrationConfig' -Value '{"action":"uninstall"}' -PropertyType String -Force | Out-Null
    Write-Host 'Fully quit Claude and start Cowork. Confirm the removal run before using -Uninstall.'
    exit 0
}

if ($Uninstall) {
    if (Test-Path -LiteralPath $PolicyRegPath) {
        $key = Get-Item -LiteralPath $PolicyRegPath
        $vendor = $key.GetValue('coworkEDRIntegrationVendor')
        $archive = $key.GetValue('coworkEDRIntegration')
        $names = $key.GetValueNames()
        if ($vendor -or $archive -or $names -contains 'coworkEDRIntegrationConfig') {
            if ($vendor -ne $VendorId -or $archive -ne $stagedArchive) {
                throw 'The active Claude EDR policy does not match this Kontext package.'
            }
            foreach ($name in @('coworkEDRIntegrationConfig', 'coworkEDRIntegration', 'coworkEDRIntegrationVendor')) {
                if ($names -contains $name) {
                    Remove-ItemProperty -LiteralPath $PolicyRegPath -Name $name
                }
            }
            if (Test-Path -LiteralPath $ClaudeArgsFile) {
                Remove-Item -LiteralPath $ClaudeArgsFile -Force
            }
        }
    }
    foreach ($file in @('kontext-cowork-edr.tar.gz', 'kontext-cowork-edr.tar.gz.sig')) {
        $target = Join-Path $PackageDir $file
        if (Test-Path -LiteralPath $target) {
            Remove-Item -LiteralPath $target -Force
        }
    }
    Write-Host "Removed Kontext Cowork EDR policy keys from $PolicyRegPath and staged files."
    Write-Host 'Policy removal stops future installs only. For VM cleanup, run -RemoveSensor before -Uninstall.'
    exit 0
}

# Validate inputs strictly against Anthropic §3.7 and §3.9 rules.
if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
    throw "Missing archive: $ArchivePath"
}
if (-not (Test-Path -LiteralPath $SignaturePath -PathType Leaf)) {
    throw "Missing signature: $SignaturePath"
}
if (-not (Test-Path -LiteralPath $EnrolmentTokenFile -PathType Leaf)) {
    throw "Missing enrolment token file: $EnrolmentTokenFile"
}

$cleanCloudUrl = $CloudUrl.Trim().TrimEnd('/')
$uri = $null
if (-not [System.Uri]::TryCreate($cleanCloudUrl, [System.UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -ne 'https' -or
    -not $uri.Host -or
    $uri.UserInfo -or
    $uri.Query -or
    $uri.Fragment -or
    ($uri.AbsolutePath -and $uri.AbsolutePath -ne '/')) {
    throw 'CloudUrl must be a plain https origin URL without path, query, or userinfo.'
}

$resolvedEnrolmentTokenFile = (Resolve-Path -LiteralPath $EnrolmentTokenFile).ProviderPath
$token = ([System.IO.File]::ReadAllText($resolvedEnrolmentTokenFile)).Trim()
if (-not $token) {
    throw "Enrolment token file is empty: $EnrolmentTokenFile"
}
if ($token -match '\s') {
    throw 'Enrolment token must not contain whitespace.'
}

$cleanHostRef = $HostRef.Trim()
if ($cleanHostRef -and ($cleanHostRef -notmatch '^[A-Za-z0-9][A-Za-z0-9._:=,-]{0,255}$')) {
    throw "HostRef violates Anthropic §3.3(9a) format (must start with a letter or digit and use only [A-Za-z0-9._:=,-], max 256 chars): $cleanHostRef"
}

# Build compact coworkEDRIntegrationConfig JSON (<= 32,768 UTF-8 bytes per §3.9).
$configObj = [ordered]@{
    cloud_url       = $cleanCloudUrl
    enrolment_token = $token
}
$configJson = $configObj | ConvertTo-Json -Compress
$configByteLen = [System.Text.Encoding]::UTF8.GetByteCount($configJson)
if ($configByteLen -gt 32768) {
    throw "coworkEDRIntegrationConfig exceeds Anthropic 32,768-byte limit ($configByteLen bytes)."
}

# Stage archive and signature under Program Files (ordinary users have read, no write).
New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
Assert-SafeStagePath -Path $PackageDir

Copy-Item -LiteralPath $ArchivePath -Destination $stagedArchive -Force
Copy-Item -LiteralPath $SignaturePath -Destination $stagedSig -Force
Assert-SafeStagePath -Path $stagedArchive
Assert-SafeStagePath -Path $stagedSig

# Stage optional Windows install.args strictly as ASCII with no BOM (§3.7 item 6).
if ($cleanHostRef) {
    New-Item -ItemType Directory -Force -Path $ClaudeArgsDir | Out-Null
    Assert-SafeStagePath -Path $ClaudeArgsDir
    $ascii = New-Object System.Text.ASCIIEncoding
    [System.IO.File]::WriteAllText($ClaudeArgsFile, $cleanHostRef, $ascii)
    Assert-SafeStagePath -Path $ClaudeArgsFile
} elseif (Test-Path -LiteralPath $ClaudeArgsFile) {
    Remove-Item -LiteralPath $ClaudeArgsFile -Force
}

# Write plain REG_SZ values under HKLM\SOFTWARE\Policies\Claude (§3.7 item 4).
if (-not (Test-Path -LiteralPath $PolicyRegPath)) {
    New-Item -Path $PolicyRegPath -Force | Out-Null
}
New-ItemProperty -Path $PolicyRegPath -Name 'coworkEDRIntegration' -Value $stagedArchive -PropertyType String -Force | Out-Null
New-ItemProperty -Path $PolicyRegPath -Name 'coworkEDRIntegrationVendor' -Value $VendorId -PropertyType String -Force | Out-Null
New-ItemProperty -Path $PolicyRegPath -Name 'coworkEDRIntegrationConfig' -Value $configJson -PropertyType String -Force | Out-Null

# Helpful readiness checks for Windows QA (§3.7 item 3-4).
if (Test-Path -LiteralPath 'HKCU:\SOFTWARE\Policies\Claude') {
    Write-Warning 'HKCU:\SOFTWARE\Policies\Claude exists. Per Anthropic §3.7, once HKLM holds a value, Claude stops reading that key from HKCU.'
}

$claudePkg = $null
if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
    $claudePkg = Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue | Select-Object -First 1
}
if ($claudePkg) {
    Write-Host "Detected Claude Desktop MSIX: $($claudePkg.Name) v$($claudePkg.Version)"
} else {
    Write-Warning 'Claude Desktop MSIX package not detected for current user. Cowork on Windows requires the .msix build (>= 2.37337.1, and >= 18.35363 for coworkEDRIntegrationConfig).'
}

Write-Host "Staged Kontext Cowork EDR package in $PackageDir"
Write-Host "  coworkEDRIntegration       = $stagedArchive"
Write-Host "  coworkEDRIntegrationVendor = $VendorId"
Write-Host "  coworkEDRIntegrationConfig = <$configByteLen bytes set in $PolicyRegPath>"
if ($cleanHostRef) {
    Write-Host "  install.args               = $ClaudeArgsFile ($cleanHostRef)"
}
Write-Host 'Next: Fully quit and relaunch Claude Desktop, start a Cowork task, then export Help -> Troubleshooting -> Generate Diagnostic Report and check cowork-edr-integration.txt.'
