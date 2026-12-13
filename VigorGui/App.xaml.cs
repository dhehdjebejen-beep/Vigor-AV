using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Data;
using VigorGui.Core;

namespace VigorGui;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.FirstOrDefault() is "--version" or "--network-connections")
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            if (e.Args.Length != 1) { Shutdown(1); return; }
            var value = e.Args[0] == "--version" ? (object)new { Version = BuildInfo.Version, BuildNumber = BuildInfo.Number }
                : NetworkConnections.Capture();
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(value, WireJson.Options));
            Shutdown(value is NetworkSnapshot { Complete: false } ? 1 : 0);
            return;
        }
        if (e.Args.FirstOrDefault() == "--harden-engine")
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var hardened = false;
            try { hardened = e.Args.Length == 3 && int.TryParse(e.Args[1], out var pid) && ProcessAccessGuard.ApplyToEngine(pid, e.Args[2]); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
                or System.ComponentModel.Win32Exception or InvalidOperationException or System.Security.SecurityException) { }
            Shutdown(hardened ? 0 : 1);
            return;
        }
        if (e.Args.FirstOrDefault() == "--verify-authenticode")
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var code = 0;
            try
            {
                if (e.Args.Length != 2) throw new ArgumentException("--verify-authenticode requires one file.");
                Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(AuthenticodeVerifier.Verify(e.Args[1]), WireJson.Options));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException
                or System.Security.SecurityException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { Status = "error", Message = error.Message }, WireJson.Options));
                code = 1;
            }
            Shutdown(code);
            return;
        }
        var hardening = NativeHardening.Apply();
        base.OnStartup(e);
        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show("The operation could not complete. " + args.Exception.Message, "Vigor Scanner", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };
        var directory = AppContext.BaseDirectory;
        var engine = Path.Combine(directory, "engine", "vigor_scanner.exe");
        if (!File.Exists(engine)) engine = Path.Combine(directory, "vigor_scanner.exe");
        if (!File.Exists(engine))
        {
            var current = new DirectoryInfo(directory);
            for (var depth = 0; depth < 6 && current is not null; depth++, current = current.Parent)
            {
                if (!File.Exists(Path.Combine(current.FullName, "Cargo.toml"))) continue;
                directory = current.FullName;
                engine = Path.Combine(directory, "target", "debug", "vigor_scanner.exe");
                break;
            }
        }
        var window = new MainWindow(new EngineClient(engine, directory), hardening);
        window.LanguageBox.SetBinding(AutomationProperties.NameProperty, new Binding("[LanguageLabel]"));
        window.ThreadsBox.SetBinding(AutomationProperties.NameProperty, new Binding("[ThreadsLabel]"));
        window.MaxSizeBox.SetBinding(AutomationProperties.NameProperty, new Binding("[MaxSizeLabel]"));
        MainWindow = window;
        window.Show();
    }
}
