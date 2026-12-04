# Rempart - exécute UNE étape d'un test Atomic Red Team (prérequis, exécution ou nettoyage) pour lancer-atomic.ps1.
# Tourne dans un processus séparé : si l'étape se bloque (processus mis en pause par Rempart, test sans fin…),
# le lanceur principal peut la fermer sans perdre le reste de la série.
# VM de test uniquement.
param(
    [Parameter(Mandatory = $true)][string]$Technique,
    [Parameter(Mandatory = $true)][int]$Test,
    [Parameter(Mandatory = $true)][ValidateSet('prerequis', 'execution', 'nettoyage')][string]$Mode,
    [int]$TimeoutSeconds = 90,
    [Parameter(Mandatory = $true)][string]$OutFile,
    [string]$ExecLog = '',
    [string]$AtomicRoot = 'C:\AtomicRedTeam'
)

$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Write-Out([string]$Text) { [System.IO.File]::AppendAllText($OutFile, $Text + "`r`n", $utf8) }

Write-Out ('=== Étape {0} de {1}-{2} : début {3:yyyy-MM-dd HH:mm:ss.fff} (heure locale), PID {4}' -f $Mode, $Technique, $Test, (Get-Date), $PID)
try {
    Import-Module (Join-Path $AtomicRoot 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1') -Force -ErrorAction Stop
}
catch {
    Write-Out "ERREUR : module Atomic impossible à charger : $($_.Exception.Message)"
    exit 90
}

$params = @{
    AtomicTechnique     = $Technique
    TestNumbers         = $Test
    PathToAtomicsFolder = (Join-Path $AtomicRoot 'atomics')
    TimeoutSeconds      = $TimeoutSeconds
}
switch ($Mode) {
    'prerequis' { $params.GetPrereqs = $true }
    'nettoyage' { $params.Cleanup = $true }
    'execution' { if ($ExecLog) { $params.ExecutionLogPath = $ExecLog } }
}

$code = 0
try {
    Invoke-AtomicTest @params *>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) {
            Write-Out ('ERREUR : ' + $_.ToString())
        }
        else {
            Write-Out (($_ | Out-String -Width 400).TrimEnd())
        }
    }
}
catch {
    Write-Out "ERREUR : Invoke-AtomicTest a échoué : $($_.Exception.Message)"
    $code = 91
}

Write-Out ('=== Fin {0:yyyy-MM-dd HH:mm:ss.fff}' -f (Get-Date))
exit $code
