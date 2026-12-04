# Génère assets\rempart.ico (bouclier dégradé menthe -> cyan) sans aucune dépendance externe.
# Usage : powershell -ExecutionPolicy Bypass -File tools\make-icon.ps1
param([string]$OutFile = (Join-Path $PSScriptRoot "..\assets\rempart.ico"))

Add-Type -AssemblyName System.Drawing

function New-ShieldBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [single]$size
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    # Bouclier : haut plat légèrement arrondi, pointe en bas
    $l = $s * 0.14; $r = $s * 0.86; $t = $s * 0.08; $mid = $s * 0.5; $b = $s * 0.94
    $path.StartFigure()
    $path.AddLine($mid, $t, $r, ($t + $s * 0.10))
    $path.AddBezier($r, ($t + $s * 0.10), $r, ($s * 0.55), ($s * 0.72), ($s * 0.80), $mid, $b)
    $path.AddBezier($mid, $b, ($s * 0.28), ($s * 0.80), $l, ($s * 0.55), $l, ($t + $s * 0.10))
    $path.CloseFigure()

    $rect = New-Object System.Drawing.RectangleF 0, 0, $s, $s
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(255, 46, 230, 166)), ([System.Drawing.Color]::FromArgb(255, 24, 160, 255)), 60.0
    $g.FillPath($brush, $path)

    # Liseré intérieur sombre
    $inner = $path.Clone()
    $m = New-Object System.Drawing.Drawing2D.Matrix
    $m.Translate($s * 0.5, $s * 0.5)
    $m.Scale(0.72, 0.72)
    $m.Translate(-$s * 0.5, -$s * 0.48)
    $inner.Transform($m)
    $dark = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 11, 15, 23))
    $g.FillPath($dark, $inner)

    # Coche (check) menthe
    $penW = [Math]::Max(1.5, $s * 0.085)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 46, 230, 166)), $penW
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $pts = @(
        (New-Object System.Drawing.PointF ($s * 0.36), ($s * 0.49)),
        (New-Object System.Drawing.PointF ($s * 0.46), ($s * 0.59)),
        (New-Object System.Drawing.PointF ($s * 0.65), ($s * 0.38))
    )
    $g.DrawLines($pen, $pts)

    $g.Dispose()
    return $bmp
}

$sizes = @(256, 64, 48, 32, 24, 16)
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
