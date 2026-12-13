using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace VigorGui;

/// <summary>Keeps the native caption, resizing and system menu with the dark app palette.</summary>
public static class WindowAppearance
{
    public static readonly DependencyProperty DarkCaptionProperty = DependencyProperty.RegisterAttached(
        "DarkCaption", typeof(bool), typeof(WindowAppearance), new PropertyMetadata(false, Changed));

    private static readonly DependencyProperty CaptionSourceProperty = DependencyProperty.RegisterAttached(
        "CaptionSource", typeof(HwndSource), typeof(WindowAppearance));

    public static bool GetDarkCaption(DependencyObject target) => (bool)target.GetValue(DarkCaptionProperty);
    public static void SetDarkCaption(DependencyObject target, bool value) => target.SetValue(DarkCaptionProperty, value);

    private static void Changed(DependencyObject target, DependencyPropertyChangedEventArgs args)
    {
        if (target is not Window window) return;
        window.SourceInitialized -= SourceInitialized;
        window.Closed -= Closed;
        Detach(window);
        if ((bool)args.NewValue)
        {
            window.SourceInitialized += SourceInitialized;
            window.Closed += Closed;
            Attach(window);
        }
        var handle = new WindowInteropHelper(window).Handle;
        if (handle != 0) Apply(handle, (bool)args.NewValue);
    }

    private static void SourceInitialized(object? sender, EventArgs args)
    {
        if (sender is not Window window) return;
        Attach(window);
        Apply(new WindowInteropHelper(window).Handle, GetDarkCaption(window));
    }

    private static void Attach(Window window)
    {
        if (window.GetValue(CaptionSourceProperty) is HwndSource) return;
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == 0 || HwndSource.FromHwnd(handle) is not { } source) return;
        source.AddHook(CaptionMessage);
        window.SetValue(CaptionSourceProperty, source);
    }

    private static void Detach(Window window)
    {
        if (window.GetValue(CaptionSourceProperty) is not HwndSource source) return;
        source.RemoveHook(CaptionMessage);
        window.ClearValue(CaptionSourceProperty);
    }

    private static void Closed(object? sender, EventArgs args)
    {
        if (sender is not Window window) return;
        Detach(window);
        window.SourceInitialized -= SourceInitialized;
        window.Closed -= Closed;
    }

    private static nint CaptionMessage(nint handle, int message, nint wparam, nint lparam, ref bool handled)
    {
        // Windows can reset DWM caption attributes during a theme change.
        // Re-read high contrast on the window's dispatcher without polling or
        // subscribing closed windows to process-wide settings events.
        if (message is 0x001A or 0x031A) Apply(handle, true); // WM_SETTINGCHANGE / WM_THEMECHANGED
        return 0;
    }

    private static void Apply(nint handle, bool dark)
    {
        // Leave high-contrast captions under Windows' control. Unsupported DWM
        // attributes retain the normal native caption on older Windows builds.
        var enabled = dark && !SystemParameters.HighContrast ? 1 : 0;
        try
        {
            if (DwmSetWindowAttribute(handle, 20, ref enabled, sizeof(int)) < 0)
                _ = DwmSetWindowAttribute(handle, 19, ref enabled, sizeof(int));
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException) { }
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);
}
