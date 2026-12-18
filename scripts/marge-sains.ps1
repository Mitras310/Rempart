<#
.SYNOPSIS
  Controle de non-regression des regles : marge des fichiers sains.
.DESCRIPTION
  Analyse un ensemble de fichiers sains (par defaut Program Files, Program Files (x86), System32 et
  %LOCALAPPDATA%\Programs) en sensibilite maximale, pour que les regles YARA et le modele de detection soient consultes
  partout sauf sur les binaires Microsoft. Ecrit un tableau : empreinte, score final, score brut (avant les reductions de
  confiance : signature, dossier protege), indices, chemin.

  Avec -Reference (tableau d'une version precedente des regles ou du modele), compare les fichiers identiques (meme
  empreinte, meme chemin) et ECHOUE (code 1) si :
    - le score final le plus haut d'un fichier sain monte, ou
    - un fichier de plus atteint un score brut de 80 (seuil de quarantaine par defaut), ou
    - un fichier absent de la reference atteint le seuil d'alerte,
  meme sans aucune fausse alerte : la marge compte, pas seulement le zero.

  Les fichiers reconnus par empreinte (HASH.*, ex. pilote vulnerable connu) sont des detections voulues : exclus.
.EXAMPLE
  .\scripts\marge-sains.ps1 -Dossier E:\RempartLab\marge
  Premiere mesure : le tableau ecrit sert de reference.
.EXAMPLE
  .\scripts\marge-sains.ps1 -Dossier E:\RempartLab\marge -Reference E:\RempartLab\marge\20261215-1030.tsv
  Nouvelle mesure avec les regles du moment, comparee a la reference.
.EXAMPLE
  .\scripts\marge-sains.ps1 -Reference ancien.tsv -Nouveau nouveau.tsv
  Comparaison seule, sans analyser.
#>
param(
    [string]$Exe = (Join-Path $env:LOCALAPPDATA 'Rempart\artifacts\bin\Rempart.Service\debug\Rempart.Service.exe'),
    [string]$Dossier = (Join-Path $HOME 'RempartMarge'),
    [string]$Reference,
    [string]$Nouveau,
    [string[]]$Cibles = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:windir 'System32'), (Join-Path $env:LOCALAPPDATA 'Programs')),
    [ValidateRange(1, 12)][int]$Parts = 6,
    [int]$SeuilAlerte = 50,
    [int]$SeuilBrut = 80
)
$ErrorActionPreference = 'Stop'

function Read-Scores([string]$path) {
    $rows = @{}
    foreach ($line in [IO.File]::ReadLines($path)) {
        if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
        $c = $line.Split("`t")
        if ($c.Count -lt 7 -or $c[0] -eq '-') { continue }
        if ($c[5] -match '(^|,)HASH\.') { continue }
        $rows[$c[0] + '|' + $c[6]] = [pscustomobject]@{
            Final = [int]$c[1]; Brut = [int]$c[2]; Confiance = $c[3]; Indices = $c[5]; Chemin = $c[6]
        }
    }
    return $rows
}

function Show-Top($rows, [string]$label) {
    $max = ($rows | Measure-Object Final -Maximum).Maximum
    $brut = @($rows | Where-Object { $_.Brut -ge $SeuilBrut }).Count
    Write-Output ("{0} : {1} fichiers ; score final le plus haut {2} (marge avant alerte : {3}) ; score brut >= {4} : {5}" -f `
        $label, @($rows).Count, $max, ($SeuilAlerte - $max), $SeuilBrut, $brut)
    $rows | Sort-Object Final, Brut -Descending | Select-Object -First 5 | ForEach-Object {
        Write-Output ("   final {0,3}  brut {1,3}  {2}  ({3})" -f $_.Final, $_.Brut, $_.Chemin, $_.Indices)
    }
}

# 1. Mesure (sauf comparaison seule).
if (-not $Nouveau) {
    if (-not (Test-Path $Exe)) { throw "Introuvable : $Exe (compiler d'abord : .\scripts\dev-build.ps1 -Project src\Rempart.Service\Rempart.Service.csproj)" }
    New-Item -ItemType Directory -Force $Dossier | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $Nouveau = Join-Path $Dossier "$stamp.tsv"
    $morceaux = @()
    $i = 0
    foreach ($cible in $Cibles) {
        if (-not $cible -or -not (Test-Path $cible)) { continue }
        $i++
        Write-Output ("{0} analyse de {1} ({2} parts)..." -f (Get-Date -Format HH:mm:ss), $cible, $Parts)
        # Le dossier est analyse par plusieurs programmes cote a cote (chacun sa part de la meme liste), en priorite basse.
        $encours = foreach ($n in 1..$Parts) {
            $part = Join-Path $Dossier "$stamp-$i-$n.tsv"
            $p = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Dossier "$stamp-$i-$n.log") `
                -ArgumentList '--scan', "`"$cible`"", '--shard', "$n/$Parts", '--sensitivity', 'maximum', '--scores-out', "`"$part`""
            $null = $p.Handle
            $p.PriorityClass = 'BelowNormal'
            [pscustomobject]@{ Processus = $p; Tableau = $part; Journal = "$stamp-$i-$n.log" }
        }
        foreach ($e in $encours) {
            $e.Processus.WaitForExit()
            # 0 : rien trouve, 1 : elements signales ; tout autre code est un arret brutal, donc un tableau incomplet.
            if ($e.Processus.ExitCode -notin 0, 1 -or -not (Test-Path $e.Tableau)) { throw "Analyse incomplete : $cible (code $($e.Processus.ExitCode), voir $($e.Journal))" }
            $morceaux += $e.Tableau
        }
    }

    $out = New-Object IO.StreamWriter($Nouveau, $false, (New-Object Text.UTF8Encoding($false)))
    try {
        $out.WriteLine("#sha256`tfinal`tbrut`tconfiance`tverdict`tindices`tchemin")
        foreach ($part in $morceaux) {
            foreach ($line in [IO.File]::ReadLines($part)) {
                if (-not $line.StartsWith('#')) { $out.WriteLine($line) }
            }
        }
    }
    finally { $out.Dispose() }
    $morceaux | Remove-Item -Force
    Write-Output "Tableau : $Nouveau"
}

$new = Read-Scores $Nouveau
Show-Top $new.Values 'Mesure'
if (-not $Reference) {
    Write-Output 'Aucune reference : ce tableau pourra servir de reference a la prochaine mesure (-Reference).'
    exit 0
}

# 2. Comparaison avec la reference, sur les fichiers identiques.
$old = Read-Scores $Reference
$common = @($new.Keys | Where-Object { $old.ContainsKey($_) })
if ($common.Count -eq 0) { throw 'Aucun fichier en commun avec la reference (autre PC ou logiciels tous mis a jour ?)' }
$oldRows = $common | ForEach-Object { $old[$_] }
$newRows = $common | ForEach-Object { $new[$_] }
Write-Output ''
Write-Output ("Fichiers identiques dans les deux mesures : {0} (nouveaux : {1}, disparus ou modifies : {2})" -f `
    $common.Count, ($new.Count - $common.Count), ($old.Count - $common.Count))
Show-Top $oldRows 'Reference'
Show-Top $newRows 'Maintenant'

$rose = $common | Where-Object { $new[$_].Final -gt $old[$_].Final } |
    Sort-Object { $new[$_].Final - $old[$_].Final } -Descending
if ($rose) {
    Write-Output ("Scores finaux en hausse : {0}" -f @($rose).Count)
    $rose | Select-Object -First 15 | ForEach-Object {
        Write-Output ("   {0,3} -> {1,3}  {2}  ({3})" -f $old[$_].Final, $new[$_].Final, $new[$_].Chemin, $new[$_].Indices)
    }
}

$crossed = $common | Where-Object { $new[$_].Brut -ge $SeuilBrut -and $old[$_].Brut -lt $SeuilBrut }
if ($crossed) {
    Write-Output ("Nouveaux fichiers au-dessus du score brut {0} : {1}" -f $SeuilBrut, @($crossed).Count)
    $crossed | Select-Object -First 15 | ForEach-Object {
        Write-Output ("   brut {0,3} -> {1,3}  {2}  ({3})" -f $old[$_].Brut, $new[$_].Brut, $new[$_].Chemin, $new[$_].Indices)
    }
}

$oldMax = ($oldRows | Measure-Object Final -Maximum).Maximum
$newMax = ($newRows | Measure-Object Final -Maximum).Maximum
$oldBrut = @($oldRows | Where-Object { $_.Brut -ge $SeuilBrut }).Count
$newBrut = @($newRows | Where-Object { $_.Brut -ge $SeuilBrut }).Count
$fail = @()
if ($newMax -gt $oldMax) { $fail += "score final le plus haut en hausse ($oldMax -> $newMax)" }
if ($newBrut -gt $oldBrut) { $fail += "fichiers au-dessus du score brut ${SeuilBrut} : $oldBrut -> $newBrut" }
# Fichiers absents de la reference (logiciel mis a jour, type de fichier lu depuis peu) : aucun ne doit donner d'alerte.
$inconnus = @($new.Keys | Where-Object { -not $old.ContainsKey($_) -and $new[$_].Final -ge $SeuilAlerte })
if ($inconnus.Count -gt 0) {
    $fail += "$($inconnus.Count) fichier(s) nouveau(x) au-dessus du seuil d'alerte"
    $inconnus | Select-Object -First 15 | ForEach-Object { Write-Output ("   nouveau : final {0,3}  {1}  ({2})" -f $new[$_].Final, $new[$_].Chemin, $new[$_].Indices) }
}
Write-Output ''
if ($fail.Count -gt 0) {
    Write-Output ('CONTROLE ECHOUE : ' + ($fail -join ' ; '))
    exit 1
}
Write-Output ("CONTROLE REUSSI : marge gardee (score final le plus haut {0} -> {1} ; score brut >= {2} : {3} -> {4})" -f `
    $oldMax, $newMax, $SeuilBrut, $oldBrut, $newBrut)
exit 0
