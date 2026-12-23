<#
  Rempart - compilation et signature de TEST du pilote noyau (rempartdrv.sys).

  Prerequis : Visual Studio 2026 avec "Developpement Desktop en C++", les bibliotheques Spectre et le composant
  "Windows Driver Kit". Le kit de pilotes (en-tetes et bibliotheques du noyau) vient des paquets NuGet officiels de
  Microsoft, extraits dans %LOCALAPPDATA%\Rempart\wdk\packages (option -DownloadWdk pour les telecharger, ~312 Mo).

  Etapes :
    1. copie des sources hors de Documents (Acces controle aux dossiers) ;
    2. compilation avec MSBuild (Release x64, avertissements = erreurs) ;
    3. signature avec le certificat de test "Rempart Test" (cree dans le magasin de l'utilisateur au premier passage) ;
    4. preparation du dossier a copier dans la VM : pilote, certificat public, scripts d'installation.

  Le pilote ne doit etre charge QUE dans une machine virtuelle de test, en mode "test signing".

  Usage :
    powershell -ExecutionPolicy Bypass -File scripts\build-driver.ps1
    powershell -ExecutionPolicy Bypass -File scripts\build-driver.ps1 -DownloadWdk
#>
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',
    [switch]$DownloadWdk
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:LOCALAPPDATA 'Rempart'
$mirror = Join-Path $work 'build-src'
$packages = Join-Path $work 'wdk\packages'
$out = Join-Path $work "artifacts\driver\$Configuration"
$dist = Join-Path $work 'dist-driver'
$certSubject = 'CN=Rempart Test (pilote de test)'

$wdkPackages = @(
    @('Microsoft.Windows.SDK.CPP', '10.0.28000.2957'),
    @('Microsoft.Windows.SDK.CPP.x64', '10.0.28000.2957'),
    @('Microsoft.Windows.WDK.x64', '10.0.28000.2526')
)

# ------------------------------------------------------------------ 1. kit de pilotes (paquets NuGet)
$missing = $wdkPackages | Where-Object { -not (Test-Path (Join-Path $packages "$($_[0]).$($_[1])\.ok")) }
if ($missing) {
    if (-not $DownloadWdk) {
        throw "Kit de pilotes absent de $packages. Relancez avec -DownloadWdk (telechargement d'environ 312 Mo depuis nuget.org)."
    }

    Add-Type -AssemblyName System.Net.Http
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    New-Item -ItemType Directory -Force $packages | Out-Null
    $http = New-Object System.Net.Http.HttpClient
    $http.Timeout = [TimeSpan]::FromMinutes(15)
    $http.DefaultRequestHeaders.UserAgent.ParseAdd('Rempart-Build/0.1')
    foreach ($p in $missing) {
        $id = $p[0]; $version = $p[1]; $lower = $id.ToLowerInvariant()
        $dir = Join-Path $packages "$id.$version"
        $nupkg = Join-Path $packages "$lower.$version.nupkg"
        Write-Host "==> Telechargement de $id $version (nuget.org)" -ForegroundColor Cyan
        $bytes = $http.GetByteArrayAsync("https://api.nuget.org/v3-flatcontainer/$lower/$version/$lower.$version.nupkg").GetAwaiter().GetResult()
        [IO.File]::WriteAllBytes($nupkg, $bytes)
        if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
        [IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $dir)
        Remove-Item $nupkg
        New-Item (Join-Path $dir '.ok') -ItemType File | Out-Null
    }
}

# ------------------------------------------------------------------ 2. compilation
Write-Host "==> Copie des sources vers $mirror" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $mirror | Out-Null
robocopy $root $mirror /MIR /XD .git .vs bin obj artifacts /XF *.user *.suo atomic-etape.ps1 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Echec de la copie des sources (robocopy $LASTEXITCODE)" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "Visual Studio Installer introuvable : installez Visual Studio 2026." }
$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'MSBuild\**\Bin\amd64\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw "MSBuild (charge de travail C++) introuvable dans Visual Studio." }

Write-Host "==> Compilation du pilote ($Configuration x64)" -ForegroundColor Cyan
$project = Join-Path $mirror 'src\Rempart.Driver\Rempart.Driver.vcxproj'
& $msbuild $project /nologo /m /v:minimal /p:Configuration=$Configuration /p:Platform=x64 "/p:RempartWdkPackages=$packages"
if ($LASTEXITCODE -ne 0) { throw "Echec de compilation du pilote." }
$sys = Join-Path $out 'rempartdrv.sys'
if (-not (Test-Path $sys)) { throw "Pilote introuvable apres compilation : $sys" }

# ------------------------------------------------------------------ 3. signature de test
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $certSubject -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    Write-Host "==> Creation du certificat de test '$certSubject' (magasin de l'utilisateur)" -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $certSubject -CertStoreLocation Cert:\CurrentUser\My `
        -HashAlgorithm SHA256 -KeyLength 3072 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(3)
}

$signtool = Join-Path $packages 'Microsoft.Windows.SDK.CPP.10.0.28000.2957\c\bin\10.0.28000.0\x64\signtool.exe'
Write-Host "==> Signature de test ($($cert.Thumbprint))" -ForegroundColor Cyan
& $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $sys
if ($LASTEXITCODE -ne 0) { throw "Echec de la signature du pilote." }

# ------------------------------------------------------------------ 4. dossier pour la VM
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item $sys $dist
$pdb = Join-Path $out 'rempartdrv.pdb'
if (Test-Path $pdb) { Copy-Item $pdb $dist }
Export-Certificate -Cert $cert -FilePath (Join-Path $dist 'RempartTest.cer') -Type CERT | Out-Null
Copy-Item (Join-Path $root 'src\Rempart.Driver\install-driver.ps1') $dist
Copy-Item (Join-Path $root 'src\Rempart.Driver\uninstall-driver.ps1') $dist

Write-Host ""
Write-Host "Pilote compile et signe (test) : $dist" -ForegroundColor Green
Get-ChildItem $dist | ForEach-Object { Write-Host ("   {0,-24} {1,10:N0} octets" -f $_.Name, $_.Length) }
Write-Host "A installer UNIQUEMENT dans la VM : install-driver.ps1 (mode test signing requis)." -ForegroundColor Yellow
