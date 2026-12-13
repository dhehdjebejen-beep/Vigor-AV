using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace VigorGui;

public partial class ActivityRadar : UserControl
{
    public static readonly DependencyProperty IsActiveProperty = DependencyProperty.Register(nameof(IsActive), typeof(bool),
        typeof(ActivityRadar), new PropertyMetadata(false, (source, _) => ((ActivityRadar)source).UpdateAnimation()));
    public bool IsActive { get => (bool)GetValue(IsActiveProperty); set => SetValue(IsActiveProperty, value); }
    public ActivityRadar()
    {
        InitializeComponent();
        IsVisibleChanged += (_, _) => UpdateAnimation();
        Unloaded += (_, _) => Rotation.BeginAnimation(RotateTransform.AngleProperty, null);
    }
    private void UpdateAnimation()
    {
        if (Rotation is null) return;
        Rotation.BeginAnimation(RotateTransform.AngleProperty, IsActive && IsVisible && SystemParameters.ClientAreaAnimation
            ? new DoubleAnimation(0, 360, TimeSpan.FromSeconds(2.4)) { RepeatBehavior = RepeatBehavior.Forever } : null);
    }
}
