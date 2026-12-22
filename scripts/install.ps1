<#
  Rempart - installation du service de protection (droits administrateur requis).

  Ce script :
    1. compile et publie Rempart si necessaire (scripts\build.ps1 -Publish) ;
    2. copie les binaires dans C:\Program Files\Rempart (dossier protege en ecriture) ;
    3. cree le service Windows "Rempart" (LocalSystem, demarrage automatique, redemarrage en cas d'echec) ;
    4. propose d'autoriser Rempart dans l'"Acces controle aux dossiers" (necessaire aux fichiers leurres anti-ransomware) ;
    5. ajoute un raccourci au menu Demarrer et l'icone de notification a l'ouverture de session ;
    6. demarre le service puis l'interface.

  Usage (PowerShell administrateur) :
    powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#>
param(
    [string]$Source = '',
    [switch]$AllowControlledFolderAccess,
    [switch]$NoPrompt
)

$ErrorActionPreference = 'Stop'
trap {
    Write-Host ""
    Write-Host "ERREUR : $_" -ForegroundColor Red
    Write-Host "L'installation n'est pas terminee. Journal du service : C:\ProgramData\Rempart\Logs" -ForegroundColor Red
    if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
    exit 1
}
$InstallDir = Join-Path $env:ProgramFiles 'Rempart'
$ServiceName = 'Rempart'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- Determination des binaires (avant elevation : LOCALAPPDATA de l'utilisateur courant) ---
if (-not $Source) {
    if (Test-Path (Join-Path $PSScriptRoot 'Rempart.Service.exe')) {
        $Source = $PSScriptRoot
    }
    else {
        $Source = Join-Path $env:LOCALAPPDATA 'Rempart\dist'
        if (-not (Test-Path (Join-Path $Source 'Rempart.Service.exe'))) {
            Write-Host "==> Compilation et publication de Rempart..." -ForegroundColor Cyan
            & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build.ps1') -Publish
            if ($LASTEXITCODE -ne 0) { throw "La compilation a echoue." }
        }
    }
}

if (-not (Test-Admin)) {
    Write-Host "Elevation administrateur requise : validez la demande Windows..." -ForegroundColor Yellow
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Source', "`"$Source`"")
    if ($AllowControlledFolderAccess) { $argsList += '-AllowControlledFolderAccess' }
    if ($NoPrompt) { $argsList += '-NoPrompt' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argsList
    exit 0
}

if (-not (Test-Path (Join-Path $Source 'Rempart.Service.exe'))) { throw "Binaires introuvables dans $Source" }

# --- Un clic dans la fenetre ne doit pas geler l'installation ---
# (Le mode "Selection" de la console suspend le script jusqu'a l'appui sur Echap : on le desactive.)
try {
    Add-Type -Namespace RempartSetup -Name ConsoleMode -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr handle, out uint mode);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr handle, uint mode);
'@
    $stdin = [RempartSetup.ConsoleMode]::GetStdHandle(-10)
    [uint32]$mode = 0
    if ([RempartSetup.ConsoleMode]::GetConsoleMode($stdin, [ref]$mode)) {
        # ENABLE_QUICK_EDIT_MODE (0x40) retire, ENABLE_EXTENDED_FLAGS (0x80) requis pour que le changement soit pris en compte
        [void][RempartSetup.ConsoleMode]::SetConsoleMode($stdin, (($mode -band (-bnot 0x40)) -bor 0x80))
    }
}
catch { }

function Confirm-Choice([string]$Title, [string]$Message) {
    # Fenetre de dialogue au premier plan (plus visible qu'une question dans la console) ; repli sur la console si besoin.
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
        $result = [System.Windows.Forms.MessageBox]::Show($owner, $Message, $Title, 'YesNo', 'Question')
        $owner.Dispose()
        return ($result -eq [System.Windows.Forms.DialogResult]::Yes)
    }
    catch {
        $answer = Read-Host "$Message [O/n]"
        return ($answer -eq '' -or $answer -match '^[oOyY]')
    }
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
Write-Host ""
Write-Host "   Rempart - installation" -ForegroundColor Green
Write-Host "   Source  : $Source"
Write-Host "   Cible   : $InstallDir"
Write-Host ""

# --- Arret / suppression d'une version precedente ---
$keepService = $false
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "==> Arret de la version installee..." -ForegroundColor Cyan
    if (-not (Stop-RempartService)) {
        throw "Rempart n'a pas pu etre arrete. Relancez ce script et acceptez la maintenance, ou redemarrez en mode sans echec."
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -eq 5) {
        # Rempart abime (un fichier supprime, par exemple) : son service est mort en restant verrouille. Ses reglages sont
        # encore les bons : il est garde tel quel, les fichiers sont remis et il redemarre.
        $conf = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        if ($conf.PathName -ne ('"' + (Join-Path $InstallDir 'Rempart.Service.exe') + '"') -or $conf.StartMode -ne 'Auto' -or $conf.StartName -ne 'LocalSystem') {
            throw "Le service de Rempart est verrouille et ses reglages ont change. Redemarrez Windows, puis relancez ce script."
        }
        $keepService = $true
    }
    Start-Sleep -Seconds 1
}
Get-Process -Name 'Rempart' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# --- Copie des binaires ---
Write-Host "==> Copie des fichiers..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force $InstallDir | Out-Null
robocopy $Source $InstallDir /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copie impossible vers $InstallDir (robocopy $LASTEXITCODE)" }

# --- Service Windows ---
Write-Host "==> Creation du service..." -ForegroundColor Cyan
$exe = Join-Path $InstallDir 'Rempart.Service.exe'
if ($keepService) {
    Write-Host "    Service existant garde tel quel (verrouille, reglages corrects)."
}
else {
    New-Service -Name $ServiceName -BinaryPathName "`"$exe`"" -DisplayName 'Rempart - Protection en temps reel' `
        -Description 'Antivirus local et souverain : protection temps reel des fichiers, processus, scripts, reseau et anti-ransomware. Aucune telemetrie.' `
        -StartupType Automatic | Out-Null
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
    & sc.exe failureflag $ServiceName 1 | Out-Null
}

# --- Acces controle aux dossiers (Windows Defender) ---
try {
    $cfa = (Get-MpPreference).EnableControlledFolderAccess
}
catch { $cfa = 0 }
if ($cfa -eq 1) {
    Write-Host ""
    Write-Host "L'Acces controle aux dossiers de Windows Defender est actif sur ce PC." -ForegroundColor Yellow
    Write-Host "Rempart doit y etre autorise pour deposer ses fichiers leurres anti-ransomware dans"
    Write-Host "Documents, Bureau et Images. Sans cela, ce bouclier fonctionne sans leurres."
    $allow = $AllowControlledFolderAccess
    if (-not $allow -and -not $NoPrompt) {
        Write-Host "    -> Repondez dans la fenetre de dialogue qui vient de s'ouvrir." -ForegroundColor Yellow
        $allow = Confirm-Choice 'Rempart - Acces controle aux dossiers' ("L'Acces controle aux dossiers de Windows est actif.`n`n" +
            "Autoriser Rempart.Service.exe a deposer ses fichiers leurres anti-ransomware dans Documents, Bureau et Images ?`n`n" +
            "Oui : protection anti-ransomware complete.`nNon : ce bouclier fonctionne sans leurres (modifiable plus tard en relancant l'installation).")
    }
    if ($allow) {
        Add-MpPreference -ControlledFolderAccessAllowedApplications $exe
        Write-Host "    Rempart.Service.exe autorise." -ForegroundColor Green
    }
    else {
        Write-Host "    Ignore : les leurres resteront inactifs (vous pourrez relancer ce script plus tard)." -ForegroundColor DarkYellow
    }
}

# --- Raccourci et demarrage de l'interface ---
Write-Host "==> Raccourci du menu Demarrer et icone de notification..." -ForegroundColor Cyan
$ui = Join-Path $InstallDir 'Rempart.exe'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Rempart.lnk'
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($shortcut)
$lnk.TargetPath = $ui
$lnk.WorkingDirectory = $InstallDir
$lnk.Description = 'Rempart - antivirus local et souverain'
$logo = Join-Path $InstallDir 'Rempart-citadelle.ico'
$lnk.IconLocation = if (Test-Path $logo) { "$logo,0" } else { "$ui,0" }
$lnk.Save()
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Rempart' -Value "`"$ui`" --tray"

# --- Demarrage ---
Write-Host "==> Demarrage du service..." -ForegroundColor Cyan
Start-Service $ServiceName
Start-Sleep -Seconds 3
$svc = Get-Service $ServiceName
Write-Host "    Service : $($svc.Status)" -ForegroundColor Green

# L'interface est lancee sans privileges (via l'explorateur).
Start-Process explorer.exe -ArgumentList "`"$ui`""

Write-Host ""
Write-Host "Rempart est installe et actif." -ForegroundColor Green
Write-Host "  Interface        : menu Demarrer > Rempart (ou icone de la zone de notification)"
Write-Host "  Donnees / logs   : C:\ProgramData\Rempart"
Write-Host "  Desinstallation  : powershell -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`""
Write-Host ""
if (-not $NoPrompt) { Read-Host "Appuyez sur Entree pour fermer" | Out-Null }
