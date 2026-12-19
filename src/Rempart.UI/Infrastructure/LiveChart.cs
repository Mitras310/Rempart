using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Courbe en direct (une ou deux séries de même unité, échelle commune) : dernier point à droite, lecture au survol.
/// </summary>
public sealed class LiveChart : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = Register(nameof(Values), typeof(IReadOnlyList<double>), null);
    public static readonly DependencyProperty Values2Property = Register(nameof(Values2), typeof(IReadOnlyList<double>), null);
    public static readonly DependencyProperty MaximumProperty = Register(nameof(Maximum), typeof(double), 0d);
    public static readonly DependencyProperty StrokeProperty = Register(nameof(Stroke), typeof(Color), Color.FromRgb(0x33, 0x8C, 0xED));
    public static readonly DependencyProperty Stroke2Property = Register(nameof(Stroke2), typeof(Color), Color.FromRgb(0xE7, 0x66, 0x24));
    public static readonly DependencyProperty UnitProperty = Register(nameof(Unit), typeof(string), "%");
    public static readonly DependencyProperty PointsProperty = Register(nameof(Points), typeof(int), 60);
    public static readonly DependencyProperty CompactProperty = Register(nameof(Compact), typeof(bool), false);
    public static readonly DependencyProperty NameAProperty = Register(nameof(NameA), typeof(string), "");
    public static readonly DependencyProperty NameBProperty = Register(nameof(NameB), typeof(string), "");
    public static readonly DependencyProperty SecondsProperty = Register(nameof(Seconds), typeof(double), 1d);

    private static DependencyProperty Register(string name, Type type, object? fallback) =>
        DependencyProperty.Register(name, type, typeof(LiveChart), new FrameworkPropertyMetadata(fallback, FrameworkPropertyMetadataOptions.AffectsRender));

    private double _hover = -1;

    public IReadOnlyList<double>? Values { get => (IReadOnlyList<double>?)GetValue(ValuesProperty); set => SetValue(ValuesProperty, value); }
    public IReadOnlyList<double>? Values2 { get => (IReadOnlyList<double>?)GetValue(Values2Property); set => SetValue(Values2Property, value); }

    /// <summary>Haut de l'échelle (0 = automatique).</summary>
    public double Maximum { get => (double)GetValue(MaximumProperty); set => SetValue(MaximumProperty, value); }
    public Color Stroke { get => (Color)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    public Color Stroke2 { get => (Color)GetValue(Stroke2Property); set => SetValue(Stroke2Property, value); }

    /// <summary>« % », « o/s » (débit) ou « o » (taille).</summary>
    public string Unit { get => (string)GetValue(UnitProperty); set => SetValue(UnitProperty, value); }
    public int Points { get => (int)GetValue(PointsProperty); set => SetValue(PointsProperty, value); }

    /// <summary>Petite vignette : ni échelle, ni lecture au survol.</summary>
    public bool Compact { get => (bool)GetValue(CompactProperty); set => SetValue(CompactProperty, value); }
    public string NameA { get => (string)GetValue(NameAProperty); set => SetValue(NameAProperty, value); }
    public string NameB { get => (string)GetValue(NameBProperty); set => SetValue(NameBProperty, value); }
    public double Seconds { get => (double)GetValue(SecondsProperty); set => SetValue(SecondsProperty, value); }

    public static string Format(double value, string unit) => unit switch
    {
        "%" => value.ToString(value < 10 ? "0.0" : "0", Loc.Culture) + Loc.Pct,
        "o/s" => BytesConverter.Format((long)value) + "/s",
        "o" => BytesConverter.Format((long)value),
        _ => value.ToString("0.#", Loc.Culture) + " " + unit
    };

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (!Compact)
        {
            _hover = e.GetPosition(this).X;
            InvalidateVisual();
        }
    }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        _hover = -1;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w < 4 || h < 4)
        {
            return;
        }

        var a = Values ?? Array.Empty<double>();
        var b = Values2 ?? Array.Empty<double>();
        double peak = Math.Max(a.Count > 0 ? a.Max() : 0, b.Count > 0 ? b.Max() : 0);
        double max = Maximum > 0 ? Maximum : Nice(peak);
        // Les deux repères de temps ont leur propre bande, sous les courbes : une courbe proche de zéro ne les barre plus.
        double plot = Compact ? h : Math.Max(4, h - 24);
        dc.DrawRoundedRectangle(Res.Brush("Card2Brush"), null, new Rect(0, 0, w, h), Compact ? 6 : 10, Compact ? 6 : 10);
        dc.PushClip(new RectangleGeometry(new Rect(0, 0, w, h), Compact ? 6 : 10, Compact ? 6 : 10));

        var grid = new Pen(Res.Brush("BorderBrush"), 1);
        grid.Freeze();
        if (!Compact)
        {
            for (int i = 1; i < 4; i++)
            {
                double y = Math.Round(plot * i / 4) + 0.5;
                dc.DrawLine(grid, new Point(0, y), new Point(w, y));
            }
        }

        Series(dc, b, Stroke2, max, w, plot, fill: false);
        Series(dc, a, Stroke, max, w, plot, fill: b.Count == 0);

        if (!Compact)
        {
            dc.DrawText(Text(Format(max, Unit), 11, "TextMutedBrush"), new Point(10, 6));
            var left = Text(Duration(Points * Seconds), 11, "TextMutedBrush");
            dc.DrawText(left, new Point(10, h - left.Height - 5));
            var right = Text(Loc.T("maintenant"), 11, "TextMutedBrush");
            dc.DrawText(right, new Point(w - right.Width - 10, h - right.Height - 5));
            if (_hover >= 0 && a.Count > 0)
            {
                Hover(dc, a, b, max, w, plot, grid);
            }
        }

        dc.Pop();
    }

    private void Hover(DrawingContext dc, IReadOnlyList<double> a, IReadOnlyList<double> b, double max, double w, double h, Pen line)
    {
        double step = w / Math.Max(1, Points - 1);
        int fromEnd = (int)Math.Round((w - _hover) / step);
        int index = a.Count - 1 - fromEnd;
        if (index < 0 || index >= a.Count)
        {
            return;
        }

        double x = w - fromEnd * step;
        dc.DrawLine(new Pen(Res.Brush("TextMutedBrush"), 1), new Point(x, 0), new Point(x, h));
        Dot(dc, x, Y(a[index], max, h), Stroke);
        int indexB = b.Count - 1 - fromEnd;
        bool hasB = indexB >= 0 && indexB < b.Count;
        if (hasB)
        {
            Dot(dc, x, Y(b[indexB], max, h), Stroke2);
        }

        var lines = new List<(Color? Key, FormattedText Value, FormattedText Label)>
        {
            (Stroke, Text(Format(a[index], Unit), 12.5, "TextBrush", true), Text(Loc.T(NameA), 11.5, "TextSecondaryBrush"))
        };
        if (hasB)
        {
            lines.Add((Stroke2, Text(Format(b[indexB], Unit), 12.5, "TextBrush", true), Text(Loc.T(NameB), 11.5, "TextSecondaryBrush")));
        }

        var when = Text(fromEnd == 0 ? Loc.T("maintenant") : Loc.F("il y a {0}", Duration(fromEnd * Seconds)), 11, "TextMutedBrush");
        double width = Math.Max(when.Width, lines.Max(l => 18 + l.Value.Width + 8 + l.Label.Width)) + 20;
        double height = 14 + when.Height + lines.Count * 19;
        double left = x + 12 + width > w ? x - 12 - width : x + 12;
        var box = new Rect(Math.Max(2, left), 8, width, height);
        dc.DrawRoundedRectangle(new SolidColorBrush(Color.FromRgb(0x1A, 0x22, 0x30)), new Pen(Res.Brush("BorderStrongBrush"), 1), box, 8, 8);
        dc.DrawText(when, new Point(box.X + 10, box.Y + 6));
        double y = box.Y + 8 + when.Height;
        foreach (var (key, value, label) in lines)
        {
            dc.DrawLine(new Pen(new SolidColorBrush(key!.Value), 3) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round }, new Point(box.X + 11, y + 9), new Point(box.X + 22, y + 9));
            dc.DrawText(value, new Point(box.X + 28, y));
            dc.DrawText(label, new Point(box.X + 36 + value.Width, y + 1));
            y += 19;
        }
    }

    private static void Dot(DrawingContext dc, double x, double y, Color color) =>
        dc.DrawEllipse(new SolidColorBrush(color), new Pen(Res.Brush("Card2Brush"), 2), new Point(x, y), 5, 5);

    private static double Y(double value, double max, double h) => h - 2 - Math.Clamp(value / max, 0, 1) * (h - 6);

    private void Series(DrawingContext dc, IReadOnlyList<double> values, Color color, double max, double w, double h, bool fill)
    {
        if (values.Count < 2)
        {
            return;
        }

        double step = w / Math.Max(1, Points - 1);
        int count = Math.Min(values.Count, Points);
        var points = new List<Point>(count);
        for (int i = 0; i < count; i++)
        {
            points.Add(new Point(w - (count - 1 - i) * step, Y(values[values.Count - count + i], max, h)));
        }

        if (fill)
        {
            var area = new StreamGeometry();
            using (var g = area.Open())
            {
                g.BeginFigure(new Point(points[0].X, h), true, true);
                g.PolyLineTo(points, true, true);
                g.LineTo(new Point(points[^1].X, h), true, true);
            }

            area.Freeze();
            var wash = new SolidColorBrush(Color.FromArgb(0x26, color.R, color.G, color.B));
            wash.Freeze();
            dc.DrawGeometry(wash, null, area);
        }

        var path = new StreamGeometry();
        using (var g = path.Open())
        {
            g.BeginFigure(points[0], false, false);
            g.PolyLineTo(points.Skip(1).ToList(), true, true);
        }

        path.Freeze();
        var pen = new Pen(new SolidColorBrush(color), Compact ? 1.5 : 2) { LineJoin = PenLineJoin.Round };
        pen.Freeze();
        dc.DrawGeometry(null, pen, path);
    }

    private static string Duration(double seconds) => seconds < 90 ? $"{seconds:0} s" : $"{seconds / 60:0.#} min";

    private FormattedText Text(string text, double size, string brush, bool bold = false) =>
        new(text, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
            new Typeface(new FontFamily("Segoe UI Variable Text, Segoe UI"), FontStyles.Normal, bold ? FontWeights.SemiBold : FontWeights.Normal, FontStretches.Normal), size, Res.Brush(brush),
            VisualTreeHelper.GetDpi(this).PixelsPerDip);

    private double Nice(double peak)
    {
        if (peak <= 0)
        {
            return Unit == "%" ? 100 : 1024;
        }

        double unit = Unit is "o/s" or "o" ? Math.Pow(1024, Math.Floor(Math.Log(Math.Max(1, peak), 1024))) : 1;
        double v = peak * 1.1 / unit;
        double scale = Math.Pow(10, Math.Floor(Math.Log10(v)));
        double n = v / scale;
        return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * scale * unit;
    }
}
