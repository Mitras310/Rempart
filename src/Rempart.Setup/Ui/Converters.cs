using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace Rempart.Setup.Ui;

/// <summary>true → visible ; « Invert » en paramètre inverse le sens.</summary>
public sealed class VisibleWhen : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool flag = value is bool b && b;
        if (parameter is string p && p == "Invert")
        {
            flag = !flag;
        }

        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>Visible seulement si toutes les valeurs liées sont vraies.</summary>
public sealed class AllTrue : IMultiValueConverter
{
    public static AllTrue Instance { get; } = new();

    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture)
    {
        foreach (object value in values)
        {
            if (value is not bool b || !b)
            {
                return Visibility.Collapsed;
            }
        }

        return Visibility.Visible;
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>Inverse un booléen.</summary>
public sealed class Not : IValueConverter
{
    public static Not Instance { get; } = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => !(value is bool b && b);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => !(value is bool b && b);
}
