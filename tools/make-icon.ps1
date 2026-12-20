# Génère assets\rempart.ico (écu crénelé de pierre claire sur fond de nuit, porte éclairée) sans aucune dépendance externe.
# Usage : powershell -ExecutionPolicy Bypass -File tools\make-icon.ps1
param([string]$OutFile = (Join-Path $PSScriptRoot "..\assets\rempart.ico"))

Add-Type -AssemblyName System.Drawing

# Par taille : largeur d'un merlon, largeur d'un créneau, en pixels entiers (bords nets jusqu'en 16 pixels).
$grid = @{ 16 = @(2, 2); 20 = @(3, 2); 24 = @(4, 2); 32 = @(5, 3); 40 = @(6, 4); 48 = @(8, 4); 64 = @(10, 6); 256 = @(42, 22) }

function New-TilePath([single]$x, [single]$y, [single]$w, [single]$h, [single]$radius) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $radius
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return , $p
}

function New-ShieldBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    # Fond : le bleu nuit de Rempart, assez clair pour se détacher d'une barre des tâches noire
    $tile = New-TilePath 0 0 $size $size ([single]([Math]::Max(3, $size * 0.2)))
    $night = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 43, 52, 76))
    $g.FillPath($night, $tile)

    # Écu crénelé : trois merlons, deux créneaux, pointe en bas
    $m = $grid[$size][0]; $c = $grid[$size][1]
    $w = 3 * $m + 2 * $c
    $h = [Math]::Round($w * 1.08)
    $x = [Math]::Floor(($size - $w) / 2); $y = [Math]::Round(($size - $h) / 2)
    $deep = [Math]::Max(1, [Math]::Round($w * 0.17))
    $r = $x + $w; $mid = $x + $w / 2; $b = $y + $h; $side = $y + $h * 0.5
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $corners = @(
        (New-Object System.Drawing.PointF $x, $side), (New-Object System.Drawing.PointF $x, $y),
        (New-Object System.Drawing.PointF ($x + $m), $y), (New-Object System.Drawing.PointF ($x + $m), ($y + $deep)),
        (New-Object System.Drawing.PointF ($x + $m + $c), ($y + $deep)), (New-Object System.Drawing.PointF ($x + $m + $c), $y),
        (New-Object System.Drawing.PointF ($x + 2 * $m + $c), $y), (New-Object System.Drawing.PointF ($x + 2 * $m + $c), ($y + $deep)),
        (New-Object System.Drawing.PointF ($x + 2 * $m + 2 * $c), ($y + $deep)), (New-Object System.Drawing.PointF ($x + 2 * $m + 2 * $c), $y),
        (New-Object System.Drawing.PointF $r, $y), (New-Object System.Drawing.PointF $r, $side)
    )
    $path.AddLines([System.Drawing.PointF[]]$corners)
    $path.AddBezier($r, $side, $r, ($y + $h * 0.77), ($x + $w * 0.80), ($y + $h * 0.91), $mid, $b)
    $path.AddBezier($mid, $b, ($x + $w * 0.20), ($y + $h * 0.91), $x, ($y + $h * 0.77), $x, $side)
    $path.CloseFigure()
    $stone = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 243, 240, 234))
    $g.FillPath($stone, $path)

    # Porte éclairée, à partir de 32 pixels (en dessous, ce ne serait qu'une tache)
    if ($size -ge 32) {
        $gw = [single]([Math]::Round($w * 0.24)); if (($gw % 2) -ne ($w % 2)) { $gw++ }
        $gx = [single]($mid - $gw / 2); $gt = [single]($y + $h * 0.44); $gb = [single]($y + $h * 0.74)
        $gate = New-Object System.Drawing.Drawing2D.GraphicsPath
        $gate.AddArc($gx, $gt, $gw, $gw, 180, 180)
        $gate.AddLine(($gx + $gw), ($gt + $gw / 2), ($gx + $gw), $gb)
        $gate.AddLine(($gx + $gw), $gb, $gx, $gb)
        $gate.CloseFigure()
        $light = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 232, 150, 62))
        $g.FillPath($light, $gate)
    }

    $g.Dispose()
    return $bmp
}

$sizes = @(256, 64, 48, 40, 32, 24, 20, 16)
$pngs = @()
foreach ($sz in $sizes) {
    $bmp = New-ShieldBitmap $sz
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngs += , $ms.ToArray()
    $bmp.Dispose()
}

$OutFile = [System.IO.Path]::GetFullPath($OutFile)
[void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($OutFile))

$fs = [System.IO.File]::Create($OutFile)
$bw = New-Object System.IO.BinaryWriter -ArgumentList @($fs)
$bw.Write([UInt16]0)        # reserved
$bw.Write([UInt16]1)        # type icon
$bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim)
    $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$pngs[$i].Length)
    $bw.Write([UInt32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $bw.Write($p) }
$bw.Flush(); $bw.Close()
Write-Output "Icone generee : $OutFile"
