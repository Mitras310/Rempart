<#
  Rempart - ce que Rempart consomme quand le PC est au repos (sentinelles en patrouille). Ne lance rien, ne change aucun réglage.
  À lancer dans la VM par VRAIS-VIRUS\1b-mesurer-ressources.cmd, AVANT le test des virus. Le résultat, du texte, sort avec les autres.
  Un pour cent = un pour cent de TOUT le processeur, comme dans le Gestionnaire des tâches.
#>
param([int]$Minutes = 4, [string]$Out = 'C:\RempartLab\resultats')

function Read-Rempart {
    $r = @{}
    foreach ($p in Get-Process -Name 'Rempart*' -ErrorAction SilentlyContinue) {
        if ($p.ProcessName -like '*LabSim*') { continue }
        $cpu = 0; try { $cpu = $p.TotalProcessorTime.TotalMilliseconds } catch { }
        $r[$p.Id] = [pscustomobject]@{ Nom = $p.ProcessName; Cpu = $cpu; Mo = $p.WorkingSet64 / 1MB }
    }
    $r
}

$coeurs = [Environment]::ProcessorCount
$mem = [Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
Write-Host "Mesure de Rempart au repos : $Minutes minutes. Ne touche à rien." -ForegroundColor Cyan
Write-Host "($coeurs processeurs, $mem Go de mémoire)"
Write-Host ''
$avant = Read-Rempart
if ($avant.Count -eq 0) { Write-Host 'Rempart ne tourne pas : rien à mesurer.' -ForegroundColor Red; Read-Host 'Entrée pour fermer'; exit 1 }
$montre = [Diagnostics.Stopwatch]::StartNew(); $dernier = 0.0
$points = New-Object System.Collections.Generic.List[object]; $parNom = @{}
while ($montre.Elapsed.TotalMinutes -lt $Minutes) {
    Start-Sleep -Seconds 10
    $ici = Read-Rempart; $t = $montre.Elapsed.TotalMilliseconds; $duree = $t - $dernier; $dernier = $t
    $total = 0.0; $mo = 0.0
    foreach ($id in $ici.Keys) {
        $x = $ici[$id]; $mo += $x.Mo
        $usage = if ($avant.ContainsKey($id)) { [Math]::Max(0, $x.Cpu - $avant[$id].Cpu) } else { $x.Cpu }
        $total += $usage
        if (-not $parNom.ContainsKey($x.Nom)) { $parNom[$x.Nom] = [pscustomobject]@{ Cpu = 0.0; Mo = 0.0 } }
        $parNom[$x.Nom].Cpu += $usage; $parNom[$x.Nom].Mo = [Math]::Max($parNom[$x.Nom].Mo, $x.Mo)
    }
    $pct = $total / $duree / $coeurs * 100
    $points.Add([pscustomobject]@{ S = [int]($t / 1000); Pct = $pct; Mo = $mo })
    Write-Host ('  {0,4} s   {1,5:F1} % du processeur   {2,5:F0} Mo' -f [int]($t / 1000), $pct, $mo)
    $avant = $ici
}
$tri = @($points.Pct | Sort-Object); $triMo = @($points.Mo | Sort-Object)
$lignes = @(
    "Rempart au repos, $(Get-Date -Format 'dd/MM/yyyy HH:mm'), $coeurs processeurs, $mem Go de mémoire, $Minutes minutes"
    ('Processeur : moyenne {0:F1} %, médiane {1:F1} %, maximum {2:F1} %' -f ($points.Pct | Measure-Object -Average).Average, $tri[[int][Math]::Floor($tri.Count / 2)], $tri[-1])
    ('Mémoire    : médiane {0:F0} Mo, maximum {1:F0} Mo (tous les programmes de Rempart)' -f $triMo[[int][Math]::Floor($triMo.Count / 2)], $triMo[-1])
    ''
)
$lignes += $parNom.GetEnumerator() | Sort-Object { -$_.Value.Cpu } | ForEach-Object {
    '  {0,-22} {1,5:F1} % en moyenne   {2,5:F0} Mo au plus' -f $_.Key, ($_.Value.Cpu / $montre.Elapsed.TotalMilliseconds / $coeurs * 100), $_.Value.Mo
}
$lignes += ''
$lignes += $points | ForEach-Object { '{0} s ; {1:F1} % ; {2:F0} Mo' -f $_.S, $_.Pct, $_.Mo }
New-Item -ItemType Directory -Force $Out | Out-Null
$fichier = Join-Path $Out "ressources-$(Get-Date -Format 'yyyyMMdd-HHmm').txt"
$lignes | Set-Content $fichier -Encoding UTF8
Write-Host ''
$lignes | Select-Object -First (4 + $parNom.Count) | ForEach-Object { Write-Host $_ -ForegroundColor Green }
Write-Host ''
Write-Host 'Terminé : tu peux passer à la suite.' -ForegroundColor Cyan
if ($Out -like 'C:\RempartLab*') { Read-Host 'Entrée pour fermer' | Out-Null }
