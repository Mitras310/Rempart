using System.Windows;

namespace Rempart.UI.Views;

/// <summary>Fenêtre de la forteresse : demande le code de protection, en choisit un nouveau, ou confirme une maintenance.</summary>
public partial class CodeWindow : Window
{
    private readonly bool _askCurrent;
    private readonly bool _askNew;

    public CodeWindow(string heading, string message, string accept, bool askCurrent, bool askNew)
    {
        InitializeComponent();
        _askCurrent = askCurrent;
        _askNew = askNew;
        Heading.Text = heading;
        Message.Text = message;
        Accept.Content = accept;
        CurrentLabel.Text = askNew ? "Code actuel" : "Code de protection";
        CurrentPanel.Visibility = askCurrent ? Visibility.Visible : Visibility.Collapsed;
        NewPanel.Visibility = askNew ? Visibility.Visible : Visibility.Collapsed;
        MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == System.Windows.Input.MouseButtonState.Pressed)
            {
                DragMove();
            }
        };
        Loaded += (_, _) =>
        {
            Activate();
            if (askCurrent)
            {
                CurrentBox.Focus();
            }
            else if (askNew)
            {
                NewBox.Focus();
            }
        };
    }

    public string CurrentCode => CurrentBox.Password;

    public string NewCode => NewBox.Password;

    private void OnAccept(object sender, RoutedEventArgs e)
    {
        string? problem = _askCurrent && CurrentBox.Password.Length == 0 ? "Saisissez le code."
            : _askNew && NewBox.Password.Trim().Length < 4 ? "Choisissez un code d'au moins 4 caractères."
            : _askNew && NewBox.Password != RepeatBox.Password ? "Les deux saisies du nouveau code sont différentes."
            : null;
        if (problem is not null)
        {
            Error.Text = problem;
            Error.Visibility = Visibility.Visible;
            return;
        }

        DialogResult = true;
    }
}
