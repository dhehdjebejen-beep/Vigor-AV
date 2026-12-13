using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace VigorGui;

public partial class ScanRing : UserControl
{
    public static readonly DependencyProperty IsActiveProperty = DependencyProperty.Register(nameof(IsActive), typeof(bool),
        typeof(ScanRing), new PropertyMetadata(false, (source, _) => ((ScanRing)source).RefreshAnimation()));
    public bool IsActive { get => (bool)GetValue(IsActiveProperty); set => SetValue(IsActiveProperty, value); }
    internal bool IsAnimating => Rotation.HasAnimatedProperties;
    internal bool IsWaveAnimating { get; private set; }

    public ScanRing()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        IsVisibleChanged += (_, _) => RefreshAnimation();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        SystemParameters.StaticPropertyChanged += ParametersChanged;
        RefreshAnimation();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        SystemParameters.StaticPropertyChanged -= ParametersChanged;
        Rotation.BeginAnimation(RotateTransform.AngleProperty, null);
        Wave.BeginAnimation(UIElement.OpacityProperty, null);
        WaveScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
        WaveScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
        IsWaveAnimating = false;
    }

    private void ParametersChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.ClientAreaAnimation)) RefreshAnimation();
    }

    private void RefreshAnimation()
    {
        if (Rotation is null) return;
        var animate = IsActive && IsLoaded && IsVisible && SystemParameters.ClientAreaAnimation;
        if (animate == IsAnimating) return;
        DoubleAnimation? animation = animate
            ? new(0, 360, TimeSpan.FromSeconds(1.8)) { RepeatBehavior = RepeatBehavior.Forever }
            : null;
        if (animation is not null) Timeline.SetDesiredFrameRate(animation, 30);
        Rotation.BeginAnimation(RotateTransform.AngleProperty, animation);
        if (!animate)
        {
            Wave.BeginAnimation(UIElement.OpacityProperty, null);
            WaveScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
            WaveScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
            Wave.Opacity = 0;
            WaveScale.ScaleX = WaveScale.ScaleY = .72;
            IsWaveAnimating = false;
            return;
        }
        var fade = new DoubleAnimation(0.38, 0, TimeSpan.FromSeconds(1.8)) { RepeatBehavior = RepeatBehavior.Forever };
        var scaleX = new DoubleAnimation(.72, 1.12, TimeSpan.FromSeconds(1.8)) { RepeatBehavior = RepeatBehavior.Forever };
        var scaleY = new DoubleAnimation(.72, 1.12, TimeSpan.FromSeconds(1.8)) { RepeatBehavior = RepeatBehavior.Forever };
        Timeline.SetDesiredFrameRate(fade, 30);
        Timeline.SetDesiredFrameRate(scaleX, 30);
        Timeline.SetDesiredFrameRate(scaleY, 30);
        Wave.BeginAnimation(UIElement.OpacityProperty, fade);
        WaveScale.BeginAnimation(ScaleTransform.ScaleXProperty, scaleX);
        WaveScale.BeginAnimation(ScaleTransform.ScaleYProperty, scaleY);
        IsWaveAnimating = true;
    }
}
