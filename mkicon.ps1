# Draws app.ico: a box with a keyhole. Run again only if you change the picture.
Add-Type -AssemblyName System.Drawing
$sizes = 16,20,24,32,40,48,64,128,256; $png = @()
function Add-Round($g, $brush, [single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
  $p = [Drawing.Drawing2D.GraphicsPath]::new(); $d = 2 * $r
  $p.AddArc($x, $y, $d, $d, 180, 90); $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90); $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure(); $g.FillPath($brush, $p); $p.Dispose()
}
$teal = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(15, 118, 110)); $white = [Drawing.SolidBrush]::new([Drawing.Color]::White)
$pale = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(153, 226, 217))
foreach ($s in $sizes) {
  $b = [Drawing.Bitmap]::new($s, $s); $g = [Drawing.Graphics]::FromImage($b); $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'; $g.ScaleTransform($s / 256, $s / 256)
  Add-Round $g $teal 4 4 248 248 52
  Add-Round $g $white 56 104 144 104 14
  Add-Round $g $pale 40 56 176 44 12
  $g.FillEllipse($teal, 108, 124, 40, 40)
  $g.FillPolygon($teal, [Drawing.PointF[]]@([Drawing.PointF]::new(120, 150), [Drawing.PointF]::new(136, 150), [Drawing.PointF]::new(146, 190), [Drawing.PointF]::new(110, 190)))
  $m = [IO.MemoryStream]::new(); $b.Save($m, [Drawing.Imaging.ImageFormat]::Png); $png += , $m.ToArray(); $g.Dispose(); $b.Dispose()
}
$o = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($o)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count); $at = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) { $z = [byte]($sizes[$i] % 256); $w.Write($z); $w.Write($z); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$png[$i].Length); $w.Write([uint32]$at); $at += $png[$i].Length }
foreach ($p in $png) { $w.Write($p) }
[IO.File]::WriteAllBytes("$PSScriptRoot\app.ico", $o.ToArray())
