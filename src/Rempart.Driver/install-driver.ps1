<#
  Rempart - installation du pilote noyau de TEST dans la machine virtuelle (droits administrateur).

  Ce script :
    1. refuse de s'executer hors d'une machine virtuelle (VirtualBox, Hyper-V, VMware, QEMU) ;
    2. verifie le mode "test signing" (et propose de l'activer : redemarrage necessaire, Secure Boot desactive) ;
    3. importe le certificat de test "Rempart Test" dans les magasins de la machine (VM uniquement) ;
    4. copie rempartdrv.sys, cree le service du minifiltre (groupe FSFilter Anti-Virus, altitude 328777) et le charge ;
    5. redemarre le service Rempart pour qu'il se connecte au pilote (il le rechargera ensuite tout seul a chaque demarrage).

  Desinstallation : uninstall-driver.ps1
#>
param([switch]$AutoStart, [switch]$NoPrompt)

$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($AutoStart) { $argsList += '-AutoStart' }
    if ($NoPrompt) { $argsList += '-NoPrompt' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argsList
    exit 0
}

function Stop-WithMessage([string]$Message) {
    Write-Host ""
    Write-Host $Message -ForegroundColor Red
    Read-Host "Appuyez sur Entree pour fermer" | Out-Null
    exit 1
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
$here = Split-Path -Parent $PSCommandPath
$sysSource = Join-Path $here 'rempartdrv.sys'
$cerSource = Join-Path $here 'RempartTest.cer'
$serviceName = 'RempartDrv'
$altitude = '328777'

Write-Host ""
Write-Host "   Rempart - installation du pilote noyau de TEST" -ForegroundColor Green
Write-Host ""

# ------------------------------------------------------------------ 1. machine virtuelle uniquement
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$signature = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)"
if ($signature -notmatch 'VirtualBox|innotek|VMware|Virtual Machine|Microsoft Corporation Virtual|QEMU|KVM|Xen|Parallels') {
    Stop-WithMessage "Refus : ce poste ne semble pas etre une machine virtuelle ($signature). Le pilote de test ne s'installe que dans la VM."
}
Write-Host "==> Machine virtuelle detectee : $($cs.Manufacturer) $($cs.Model)" -ForegroundColor Cyan

if (-not (Test-Path $sysSource) -or -not (Test-Path $cerSource)) {
    Stop-WithMessage "rempartdrv.sys ou RempartTest.cer introuvable a cote de ce script."
}

# ------------------------------------------------------------------ 2. mode test signing
$bcd = (& bcdedit /enum '{current}') -join "`n"
if ($bcd -notmatch '(?im)^testsigning\s+(Yes|Oui)') {
    Write-Host ""
    Write-Host "Le mode 'test signing' n'est pas actif : Windows refusera de charger un pilote signe par un certificat de test." -ForegroundColor Yellow
    $secureBoot = $false
    try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $false }
    if ($secureBoot) {
        Stop-WithMessage ("Le Secure Boot est actif dans cette VM : il interdit le mode test.`n" +
            "VirtualBox : eteignez la VM > Configuration > Systeme > Carte mere > decochez 'Activer le Secure Boot', puis relancez ce script.")
    }

    $answer = Read-Host "Activer le mode test maintenant (bcdedit /set testsigning on, redemarrage requis) ? [O/n]"
    if ($answer -eq '' -or $answer -match '^[oOyY]') {
        & bcdedit /set testsigning on | Out-Null
        Write-Host "Mode test active. Redemarrez la VM puis relancez ce script." -ForegroundColor Green
        Read-Host "Appuyez sur Entree pour fermer" | Out-Null
        exit 0
    }

    Stop-WithMessage "Installation annulee (mode test requis)."
}
Write-Host "==> Mode test signing actif" -ForegroundColor Cyan

# ------------------------------------------------------------------ 3. certificat de test (VM uniquement)
Import-Certificate -FilePath $cerSource -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $cerSource -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
Write-Host "==> Certificat 'Rempart Test' importe" -ForegroundColor Cyan

# ------------------------------------------------------------------ 4. pilote + service du minifiltre
# Le service s'arrete d'abord (maintenance) : tant qu'il tourne, le pilote refuse d'etre decharge ou remplace.
Write-Host "==> Arret du service Rempart" -ForegroundColor Cyan
if (-not (Stop-RempartService)) {
    Stop-WithMessage "Rempart n'a pas pu etre arrete : relancez ce script et acceptez la maintenance."
}

$existing = Get-Service $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "==> Dechargement de la version precedente" -ForegroundColor Cyan
    & fltmc unload $serviceName 2>$null | Out-Null
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
}
if ((& fltmc filters) -match $serviceName) {
    Stop-WithMessage "L'ancien pilote est encore charge : redemarrez la VM puis relancez ce script."
}
Remove-Item (Join-Path $env:ProgramData 'Rempart\pilote-essais.txt') -Force -ErrorAction SilentlyContinue

$sysTarget = Join-Path $env:SystemRoot 'System32\drivers\rempartdrv.sys'
Copy-Item $sysSource $sysTarget -Force

$start = if ($AutoStart) { 'auto' } else { 'demand' }
& sc.exe create $serviceName type= filesys start= $start error= normal binPath= 'System32\drivers\rempartdrv.sys' `
    group= 'FSFilter Anti-Virus' depend= FltMgr DisplayName= 'Rempart - pilote de protection (test)' | Out-Null
if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Creation du service du pilote impossible (sc.exe $LASTEXITCODE)." }

$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
New-ItemProperty -Path $key -Name SupportedFeatures -PropertyType DWord -Value 3 -Force | Out-Null
New-Item -Path "$key\Instances" -Force | Out-Null
New-ItemProperty -Path "$key\Instances" -Name DefaultInstance -PropertyType String -Value 'RempartDrv Instance' -Force | Out-Null
New-Item -Path "$key\Instances\RempartDrv Instance" -Force | Out-Null
New-ItemProperty -Path "$key\Instances\RempartDrv Instance" -Name Altitude -PropertyType String -Value $altitude -Force | Out-Null
New-ItemProperty -Path "$key\Instances\RempartDrv Instance" -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null

Write-Host "==> Chargement du pilote (fltmc load)" -ForegroundColor Cyan
& fltmc load $serviceName
if ($LASTEXITCODE -ne 0) {
    Stop-WithMessage ("Chargement refuse (code $LASTEXITCODE). Verifiez le mode test (bcdedit) et l'Observateur d'evenements " +
        "(Journaux Windows > Systeme). Pour les details : DebugView (Sysinternals) avec 'Capture Kernel'.")
}

& fltmc filters | Select-String -Pattern 'RempartDrv|Filter Name|-----' | ForEach-Object { Write-Host "   $($_.Line)" }

# ------------------------------------------------------------------ 5. connexion du service Rempart
if (Get-Service Rempart -ErrorAction SilentlyContinue) {
    Write-Host "==> Demarrage du service Rempart (connexion au pilote)" -ForegroundColor Cyan
    Start-Service Rempart
    Start-Sleep -Seconds 4
}

Write-Host ""
Write-Host "Pilote Rempart charge." -ForegroundColor Green
Write-Host "  Etat           : fltmc filters  (ligne RempartDrv)"
Write-Host "  Journal service: C:\ProgramData\Rempart\Logs (ligne 'Pilote noyau connecte')"
Write-Host "  Desinstaller   : uninstall-driver.ps1"
Write-Host ""
if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
