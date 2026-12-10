# Builds the Microsoft Store package of the native app (same Store product as
# the old app, so Store users get it as a normal update).
# Run from desktop/native after `cargo build --release --features store`.
# Uses the old app's manifest template, identity and logos (desktop/msix,
# desktop/src-tauri/icons). Not signed: the Store signs it on upload.
param(
  [string]$IdentityName = $env:MSSTORE_IDENTITY_NAME,
  [string]$Publisher = $env:MSSTORE_PUBLISHER,
  [string]$PublisherName = $env:MSSTORE_PUBLISHER_NAME
)
$ErrorActionPreference = "Stop"

$identity = Get-Content ../msix/store-identity.json -Raw | ConvertFrom-Json
if (-not $IdentityName) { $IdentityName = $identity.identityName }
if (-not $Publisher) { $Publisher = $identity.publisher }
if (-not $PublisherName) { $PublisherName = $identity.publisherName }
$DisplayName = if ($env:MSSTORE_DISPLAY_NAME) { $env:MSSTORE_DISPLAY_NAME } else { $identity.displayName }
if (-not $DisplayName) { $DisplayName = "SereS" }
Write-Host "Display name: $DisplayName"
Write-Host "Identity: $IdentityName / $Publisher / $PublisherName"

$appVersion = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
# The Store wants four numbers, the last one 0.
$version = "$appVersion.0"

$out = "msix-out"
$dir = Join-Path $out "package"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $dir "Assets") -Force | Out-Null

# The manifest starts "SereS.exe".
Copy-Item target/release/seres-native.exe (Join-Path $dir "SereS.exe")
Copy-Item assets/seres.ico (Join-Path $dir "seres.ico")
# Logos in every size Windows asks for. The "unplated" ones are what the
# taskbar and the start menu show: without them Windows puts the logo on a
# coloured square, which fills its transparent corners.
Copy-Item msix/assets/*.png (Join-Path $dir "Assets")

$escape = { param($s) [System.Security.SecurityElement]::Escape($s) }
(Get-Content ../msix/AppxManifest.xml -Raw -Encoding UTF8).
  Replace("{{IDENTITY_NAME}}", (& $escape $IdentityName)).
  Replace("{{PUBLISHER}}", (& $escape $Publisher)).
  Replace("{{PUBLISHER_NAME}}", (& $escape $PublisherName)).
  Replace("{{DISPLAY_NAME}}", (& $escape $DisplayName)).
  Replace("{{VERSION}}", $version) |
  Set-Content (Join-Path $dir "AppxManifest.xml") -Encoding UTF8

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
  Sort-Object FullName -Descending | Select-Object -First 1
if (-not $makeappx) { throw "makeappx.exe nicht gefunden (Windows SDK)" }

# Windows finds the sizes above only through an index of the package's files.
$makepri = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makepri.exe" |
  Sort-Object FullName -Descending | Select-Object -First 1
if (-not $makepri) { throw "makepri.exe nicht gefunden (Windows SDK)" }
$priConfig = Join-Path $out "priconfig.xml"
& $makepri.FullName createconfig /cf $priConfig /dq en-US /o
if ($LASTEXITCODE -ne 0) { throw "makepri createconfig ist fehlgeschlagen" }
& $makepri.FullName new /pr $dir /cf $priConfig /mn (Join-Path $dir "AppxManifest.xml") /of (Join-Path $dir "resources.pri") /o
if ($LASTEXITCODE -ne 0) { throw "makepri new ist fehlgeschlagen" }
if (-not (Test-Path (Join-Path $dir "resources.pri"))) { throw "resources.pri fehlt" }

$msix = Join-Path $out "SereS_${version}_x64.msix"
& $makeappx.FullName pack /d $dir /p $msix /o
if ($LASTEXITCODE -ne 0) { throw "makeappx ist fehlgeschlagen" }
Write-Host "Fertig: $msix"
