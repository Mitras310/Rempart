using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Rempart.Setup.Engine;

namespace Rempart.Setup.Ui;

internal abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        Raise(name);
        return true;
    }

    protected void Raise([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    /// <summary>Toutes les propriétés ont pu changer (changement de langue).</summary>
    protected void RaiseAll() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
}

internal sealed class RelayCommand : ICommand
{
    private readonly Action _execute;
    private readonly Func<bool>? _canExecute;

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged
    {
        add => CommandManager.RequerySuggested += value;
        remove => CommandManager.RequerySuggested -= value;
    }

    public bool CanExecute(object? parameter) => _canExecute?.Invoke() ?? true;

    public void Execute(object? parameter) => _execute();
}

/// <summary>Une étape de la progression (installation ou désinstallation).</summary>
internal sealed class StepItem : ObservableObject
{
    private StepState _state;

    public StepItem(string id)
    {
        Id = id;
    }

    public string Id { get; }

    public string Title => Loc.Get("step." + Id);

    public StepState State
    {
        get => _state;
        set
        {
            if (Set(ref _state, value))
            {
                Raise(nameof(IsRunning));
                Raise(nameof(IsDone));
                Raise(nameof(IsFailed));
                Raise(nameof(IsPending));
                Raise(nameof(IsSkipped));
            }
        }
    }

    public bool IsRunning => State == StepState.Running;
    public bool IsDone => State == StepState.Done;
    public bool IsFailed => State == StepState.Failed;
    public bool IsPending => State == StepState.Pending;
    public bool IsSkipped => State == StepState.Skipped;

    public void Relabel() => Raise(nameof(Title));
}

internal enum CheckLevel
{
    Ok,
    Info,
    Bad
}

/// <summary>Une ligne de « Votre PC » sur la page d'accueil.</summary>
internal sealed class CheckItem
{
    public CheckItem(string icon, string text, CheckLevel level)
    {
        Icon = icon;
        Text = text;
        Level = level;
    }

    public string Icon { get; }
    public string Text { get; }
    public CheckLevel Level { get; }
    public bool IsOk => Level == CheckLevel.Ok;
    public bool IsInfo => Level == CheckLevel.Info;
    public bool IsBad => Level == CheckLevel.Bad;
}

/// <summary>Une étape du guide, dans la colonne de gauche.</summary>
internal sealed class NavItem
{
    public NavItem(string title, int index, int current)
    {
        Title = title;
        Number = (index + 1).ToString();
        IsDone = index < current;
        IsCurrent = index == current;
        IsUpcoming = index > current;
    }

    public string Title { get; }
    public string Number { get; }
    public bool IsDone { get; }
    public bool IsCurrent { get; }
    public bool IsUpcoming { get; }
}
