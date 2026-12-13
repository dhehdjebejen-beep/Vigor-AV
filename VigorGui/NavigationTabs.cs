using System.Windows.Automation.Peers;
using System.Windows.Controls;

namespace VigorGui;

/// <summary>The sidebar supplies navigation; the template renders only the
/// selected content. Expose that visual content to screen readers instead of
/// TabControl's item peers, whose header containers are never rendered.</summary>
public sealed class NavigationTabs : TabControl
{
    protected override AutomationPeer OnCreateAutomationPeer() => new NavigationPeer(this);

    private sealed class NavigationPeer(NavigationTabs owner) : FrameworkElementAutomationPeer(owner)
    {
        protected override string GetClassNameCore() => nameof(NavigationTabs);
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Pane;
    }
}
