# Builds the Microsoft Store package (SereS.msix) from the Store build of the app.
# Run from desktop/ after `npx tauri build --no-bundle --features store`.
# The package is not signed: the Store signs it on upload.
param(
  [string]$IdentityName = $env:MSSTORE_IDENTITY_NAME,
  [string]$Publisher = $env:MSSTORE_PUBLISHER,
  [string]$PublisherName = $env:MSSTORE_PUBLISHER_NAME
)
$ErrorActionPreference = "Stop"

# Product identity from Partner Center (public values, not secrets).
# Repository variables override the file.
$identity = Get-Content msix/store-identity.json -Raw | ConvertFrom-Json
if (-not $IdentityName) { $IdentityName = $identity.identityName }
if (-not $Publisher) { $Publisher = $identity.publisher }
if (-not $PublisherName) { $PublisherName = $identity.publisherName }
# Must be a name reserved for the product in Partner Center.
$DisplayName = if ($env:MSSTORE_DISPLAY_NAME) { $env:MSSTORE_DISPLAY_NAME } else { $identity.displayName }
if (-not $DisplayName) { $DisplayName = "SereS" }
Write-Host "Display name: $DisplayName"
Write-Host "Identity: $IdentityName / $Publisher / $PublisherName"

$conf = Get-Content src-tauri/tauri.conf.json -Raw | ConvertFrom-Json
# The Store wants four numbers, the last one 0.
$version = "$($conf.version).0"

$out = "msix-out"
$dir = Join-Path $out "package"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $dir "Assets") -Force | Out-Null

Copy-Item src-tauri/target/release/seres-desktop.exe (Join-Path $dir "SereS.exe")
foreach ($logo in "StoreLogo.png", "Square44x44Logo.png", "Square150x150Logo.png") {
  Copy-Item (Join-Path src-tauri/icons $logo) (Join-Path $dir "Assets/$logo")
}

$escape = { param($s) [System.Security.SecurityElement]::Escape($s) }
(Get-Content msix/AppxManifest.xml -Raw -Encoding UTF8).
  Replace("{{IDENTITY_NAME}}", (& $escape $IdentityName)).
  Replace("{{PUBLISHER}}", (& $escape $Publisher)).
  Replace("{{PUBLISHER_NAME}}", (& $escape $PublisherName)).
  Replace("{{DISPLAY_NAME}}", (& $escape $DisplayName)).
  Replace("{{VERSION}}", $version) |
  Set-Content (Join-Path $dir "AppxManifest.xml") -Encoding UTF8

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
  Sort-Object FullName -Descending | Select-Object -First 1
if (-not $makeappx) { throw "makeappx.exe nicht gefunden (Windows SDK)" }

$msix = Join-Path $out "SereS_${version}_x64.msix"
& $makeappx.FullName pack /d $dir /p $msix /o
if ($LASTEXITCODE -ne 0) { throw "makeappx ist fehlgeschlagen" }
Write-Host "Fertig: $msix"
