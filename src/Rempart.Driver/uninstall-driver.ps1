<#
  Rempart - desinstallation du pilote noyau de TEST (droits administrateur).
  Le service Rempart continue de fonctionner sans pilote (protection ETW).
#>
param([switch]$KeepCertificate)

$ErrorActionPreference = 'Continue'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($KeepCertificate) { $argsList += '-KeepCertificate' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argsList
    exit 0
}

function Stop-RempartService {
    # Rempart (forteresse) refuse l'ordre d'arret : il s'arrete lui-meme, apres accord de l'utilisateur dans sa propre fenetre.
    $svc = Get-Service -Name 'Rempart' -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
    if ($svc.CanStop) {
        Stop-Service -Name 'Rempart' -Force -ErrorAction SilentlyContinue
    }
    else {
        $ui = Join-Path $env:ProgramFiles 'Rempart\Rempart.exe'
        if (-not (Test-Path $ui)) { return $false }
        Write-Host "    -> Rempart se protege : acceptez la maintenance dans SA fenetre (et donnez votre code si vous en avez choisi un)." -ForegroundColor Yellow
        $p = Start-Process -FilePath $ui -ArgumentList '--maintenance' -PassThru -Wait
        if ($p.ExitCode -eq 1) { Write-Host "    Maintenance refusee." -ForegroundColor Red; return $false }
        if ($p.ExitCode -ne 0) { Write-Host "    Le service ne repond pas (code $($p.ExitCode))." -ForegroundColor Red }
    }
    for ($i = 0; $i -lt 60; $i++) {
        if ((Get-Service -Name 'Rempart' -ErrorAction SilentlyContinue).Status -eq 'Stopped') { Start-Sleep -Seconds 1; return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}
$serviceName = 'RempartDrv'
if (-not (Stop-RempartService)) {
    Write-Host "Rempart n'a pas pu etre arrete : relancez ce script et acceptez la maintenance." -ForegroundColor Red
    Read-Host "Appuyez sur Entree pour fermer" | Out-Null
    exit 1
}
Write-Host "==> Dechargement du pilote" -ForegroundColor Cyan
& fltmc unload $serviceName
& sc.exe delete $serviceName | Out-Null
Start-Sleep -Seconds 1
Remove-Item (Join-Path $env:SystemRoot 'System32\drivers\rempartdrv.sys') -Force -ErrorAction SilentlyContinue

if (-not $KeepCertificate) {
    foreach ($store in 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Subject -eq 'CN=Rempart Test (pilote de test)' } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    Write-Host "==> Certificat de test retire" -ForegroundColor Cyan
}

Start-Service Rempart -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "Pilote desinstalle. Pour quitter le mode test : bcdedit /set testsigning off (puis redemarrer)." -ForegroundColor Green
Read-Host "Appuyez sur Entree pour fermer" | Out-Null
