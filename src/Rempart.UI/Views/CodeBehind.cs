using System.Windows.Controls;

namespace Rempart.UI.Views;

public partial class DashboardView : UserControl
{
    public DashboardView()
    {
        InitializeComponent();
        Scene.Approach += CloseUp.Open;
        CloseUp.HomeFrame = () =>
        {
            var frame = Scene.Frame;
            var origin = Scene.TranslatePoint(new System.Windows.Point(), CloseUp);
            frame.Translate(origin.X, origin.Y);
            return frame;
        };
        // Cachée derrière la vue rapprochée, la page garde sa place et son défilement, mais n'est plus dessinée.
        CloseUp.Covering += covering => Scroller.Visibility = covering ? System.Windows.Visibility.Hidden : System.Windows.Visibility.Visible;
        CloseUp.Returned += Scene.FocusLabel;
    }
}

public partial class ProtectionView : UserControl
{
    public ProtectionView() => InitializeComponent();
}

public partial class ActivityView : UserControl
{
    public ActivityView() => InitializeComponent();
}

public partial class FirewallView : UserControl
{
    public FirewallView() => InitializeComponent();
}

public partial class QuarantineView : UserControl
{
    public QuarantineView() => InitializeComponent();
}

public partial class SentinelsView : UserControl
{
    public SentinelsView() => InitializeComponent();
}

public partial class ImmuneView : UserControl
{
    public ImmuneView() => InitializeComponent();
}

public partial class RulesView : UserControl
{
    public RulesView() => InitializeComponent();
}

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();
}
