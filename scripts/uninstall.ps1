<#
  Rempart - desinstallation (droits administrateur requis).

  Usage :
    powershell -ExecutionPolicy Bypass -File uninstall.ps1           # conserve C:\ProgramData\Rempart (quarantaine, reglages)
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Purge    # supprime aussi la quarantaine et les journaux
#>
param([switch]$Purge, [switch]$NoPrompt)

$ErrorActionPreference = 'Continue'
$InstallDir = Join-Path $env:ProgramFiles 'Rempart'
$ServiceName = 'Rempart'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Purge) { $argsList += '-Purge' }
    if ($NoPrompt) { $argsList += '-NoPrompt' }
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
Write-Host "==> Arret de l'interface et du service..." -ForegroundColor Cyan
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    # A l'arret, le service retire ses fichiers leurres et ses filtres reseau (session WFP dynamique).
    if (-not (Stop-RempartService)) {
        Write-Host "Rempart n'a pas ete desinstalle : la maintenance n'a pas ete acceptee." -ForegroundColor Red
        if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
        exit 1
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -eq 5) {
        Write-Host "Rempart est abime et son service est reste verrouille : reinstallez d'abord Rempart, puis desinstallez-le." -ForegroundColor Red
        if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
        exit 1
    }
}
Get-Process -Name 'Rempart' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Rempart' -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "==> Nettoyage du systeme..." -ForegroundColor Cyan
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Rempart' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Rempart' -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Rempart.lnk') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Rempart.lnk') -Force -ErrorAction SilentlyContinue
# Entree de Parametres > Applications (ecrite par l'installateur Rempart-<version>-Setup.exe)
Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Rempart' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\Rempart' -Recurse -Force -ErrorAction SilentlyContinue  # langue choisie par l'installateur
try { Remove-MpPreference -ControlledFolderAccessAllowedApplications (Join-Path $InstallDir 'Rempart.Service.exe') -ErrorAction Stop } catch { }

# Sites bloques par le pare-feu : seule la section de Rempart est retiree du fichier hosts.
$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
try {
    $encoding = New-Object System.Text.UTF8Encoding($false)
    $text = [IO.File]::ReadAllText($hosts, $encoding)
    $clean = [regex]::Replace($text, '(?ms)^# >>> Rempart.*?^# <<< Rempart[^\r\n]*(\r?\n)?', '')
    if ($clean -ne $text) { [IO.File]::WriteAllText($hosts, $clean, $encoding); ipconfig /flushdns | Out-Null }
}
catch { Write-Host "    Fichier hosts non nettoye : $($_.Exception.Message)" -ForegroundColor Yellow }

# Strategie PowerShell : retiree uniquement si Rempart l'avait activee.
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
if ((Get-ItemProperty $sbl -ErrorAction SilentlyContinue).RempartManaged -eq 1) {
    Remove-ItemProperty $sbl -Name 'EnableScriptBlockLogging', 'RempartManaged' -ErrorAction SilentlyContinue
}

Write-Host "==> Suppression des fichiers..." -ForegroundColor Cyan
Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
if ($Purge) {
    Remove-Item (Join-Path $env:ProgramData 'Rempart') -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "    Quarantaine, reglages et journaux supprimes." -ForegroundColor DarkYellow
}
else {
    Write-Host "    C:\ProgramData\Rempart conserve (quarantaine et reglages). Utilisez -Purge pour le supprimer."
}

Write-Host ""
Write-Host "Rempart a ete desinstalle." -ForegroundColor Green
if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
