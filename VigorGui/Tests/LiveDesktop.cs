using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows.Automation;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

/// <summary>Black-box UI Automation driver. No application test mode, injected
/// dialogs, reflection, or direct calls into the running WPF window.</summary>
internal sealed class LiveDesktop : IDisposable
{
    private delegate bool WindowCallback(nint window, nint context);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumThreadWindows(uint thread, WindowCallback callback, nint context);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetWindowThreadProcessId(nint window, out uint processId);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(nint window);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(nint window, uint message, nuint wparam, nint lparam);

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmGetWindowAttribute(nint window, int attribute, out int value, int size);

    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SendMessageTimeout(nint window, uint message, nuint wparam, nint lparam,
        uint flags, uint timeout, out nuint result);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessMitigationPolicy(nint process, int policy, out uint buffer, nuint length);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(uint access,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    private readonly Process process;
    private readonly Timer watchdog;
    private readonly List<Task> invocations = [];
    private readonly Task<string> stdout;
    private readonly Task<string> stderr;
    private readonly List<string> steps = [];
    private readonly Stopwatch lifetime = Stopwatch.StartNew();
    private AutomationElement? mainWindow;
    private bool passed;
    public string EvidenceDirectory { get; }
    public int ProcessId => process.Id;

    public LiveDesktop(string applicationDirectory)
    {
        EvidenceDirectory = Path.Combine(FixtureDirectory.Workspace, "target", "ui-checks", "live-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(EvidenceDirectory);
        process = new Process
        {
            StartInfo = new ProcessStartInfo(Path.Combine(applicationDirectory, "VigorScanner.exe"))
            {
                WorkingDirectory = applicationDirectory, UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true
            }
        };
        var isolatedTemporaryDirectory = Path.Combine(EvidenceDirectory, "temp");
        Directory.CreateDirectory(isolatedTemporaryDirectory);
        process.StartInfo.Environment["TEMP"] = isolatedTemporaryDirectory;
        process.StartInfo.Environment["TMP"] = isolatedTemporaryDirectory;
        if (Environment.GetEnvironmentVariable("VIGOR_SELF_CONTAINED_CHECK") == "1")
        {
            var unavailableRuntime = Path.Combine(EvidenceDirectory, "no-installed-runtime");
            Directory.CreateDirectory(unavailableRuntime);
            process.StartInfo.Environment["DOTNET_ROOT"] = unavailableRuntime;
            process.StartInfo.Environment["DOTNET_ROOT_X64"] = unavailableRuntime;
            process.StartInfo.Environment["DOTNET_MULTILEVEL_LOOKUP"] = "0";
            process.StartInfo.Environment["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = Path.Combine(EvidenceDirectory, "bundle-cache");
        }
        Assert.True(process.Start(), "The real desktop executable must launch.");
        stdout = process.StandardOutput.ReadToEndAsync();
        stderr = process.StandardError.ReadToEndAsync();
        // Also unblocks remote UIA calls if the application ever hangs.
        // The complete workflow includes two languages, multiple real scans,
        // evidence searches and native dialogs on a two-core VM. Keep a total
        // watchdog without cutting off healthy later steps. The expanded
        // workflow can exceed eight minutes on this VM while making steady
        // progress; each individual control retains its 20-second deadline.
        watchdog = new Timer(_ => Kill(), null, TimeSpan.FromMinutes(12), Timeout.InfiniteTimeSpan);
        Record("Started actual executable, PID " + ProcessId);
    }

    public void Record(string step)
    {
        step = $"{lifetime.Elapsed.TotalSeconds:F3}s {step}";
        steps.Add(step);
        File.AppendAllText(Path.Combine(EvidenceDirectory, "steps.txt"), step + Environment.NewLine);
    }

    public void RecordResources(string checkpoint)
    {
        process.Refresh();
        Record($"{checkpoint}: private memory {process.PrivateMemorySize64:N0} B; working set {process.WorkingSet64:N0} B; "
            + $"peak working set {process.PeakWorkingSet64:N0} B; process CPU {process.TotalProcessorTime.TotalMilliseconds:F0} ms");
    }

    public void VerifyWindowsHardening()
    {
        var descriptor = ProcessAccessGuard.Read(process.Handle);
        Assert.NotNull(descriptor);
        Assert.Equal(descriptor, ProcessAccessGuard.Harden(descriptor));
        using (var denied = OpenProcess((uint)ProcessAccessGuard.BlockedRights, false, ProcessId))
        {
            Assert.True(denied.IsInvalid, "A new handle requesting protected process rights must be denied.");
            Assert.Equal(5, Marshal.GetLastPInvokeError());
        }
        using (var query = OpenProcess(0x1000, false, ProcessId))
            Assert.False(query.IsInvalid, "Process DACL must retain limited-query access.");
        foreach (var right in new uint[] { 1, 2, 8, 0x20, 0x40, 0x800 })
        {
            using var denied = OpenProcess(right, false, ProcessId);
            Assert.True(denied.IsInvalid, $"A new handle requesting process right 0x{right:x} must be denied.");
        }
        Record("Process DACL verified: external termination, injection, memory writes, handle duplication and suspension denied; query and normal UI exit retained");
        // Query the real isolated desktop process. Enabling permanent strict
        // handle checks in the xUnit host itself would affect other tests.
        foreach (var (policy, flags, name) in new[] { (3, 3u, "strict handles"), (6, 1u, "extension points"), (10, 7u, "image loading") })
        {
            Assert.True(GetProcessMitigationPolicy(process.Handle, policy, out var actual, sizeof(uint)),
                $"Cannot query {name}: Win32 error {Marshal.GetLastWin32Error()}");
            Assert.Equal(flags, actual & flags);
            Record($"Windows {name} mitigation verified: 0x{actual:x}");
        }
    }

    public void VerifyWindowAppearance()
    {
        var window = Find("NavScanButton");
        while (window.Current.ControlType != ControlType.Window) window = TreeWalker.ControlViewWalker.GetParent(window);
        Assert.Equal("Vigor Scanner", window.Current.Name);
        var handle = (nint)window.Current.NativeWindowHandle;
        Assert.NotEqual(0, handle);
        Assert.Equal(ProcessId, window.Current.ProcessId);
        var status = DwmGetWindowAttribute(handle, 20, out var dark, sizeof(int));
        if (status < 0) status = DwmGetWindowAttribute(handle, 19, out dark, sizeof(int));
        Assert.Equal(0, status);
        Assert.Equal(System.Windows.SystemParameters.HighContrast ? 0 : 1, dark);
        foreach (var size in new nuint[] { 0, 1 })
        {
            // WM_GETICON reads the actual caption/taskbar icons. Bound the send
            // so an unresponsive desktop cannot block the automation driver.
            Assert.NotEqual(0, SendMessageTimeout(handle, 0x007F, size, 0, 2, 1000, out var icon));
            Assert.NotEqual((nuint)0, icon);
        }
        Record("Verified real native Vigor Scanner caption, DWM dark mode and small/large window icons");
    }

    public static string StagePackage(FixtureDirectory fixture)
    {
        var requested = Environment.GetEnvironmentVariable("VIGOR_UI_PACKAGE_PATH");
        var source = Path.GetFullPath(requested ?? AppContext.BaseDirectory);
        Assert.True(source.StartsWith(FixtureDirectory.Workspace + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase),
            "Live tests must stage a package inside the workspace.");
        StorageGuard.RejectLinks(source);
        var destination = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(destination);
        var manifest = IntegrityVerifier.Verify(source);
        if (requested is not null) Assert.True(manifest.Anchored, "The requested portable package must have a valid integrity manifest.");
        if (manifest.Anchored)
        {
            foreach (var name in manifest.Hashes.Keys.Append("integrity.json")) Copy(name);
        }
        else
        {
            foreach (var name in new[] { "VigorScanner.exe", "VigorScanner.dll", "VigorScanner.deps.json", "VigorScanner.runtimeconfig.json", "VigorGui.Core.dll" }) Copy(name);
            // Host-wide Quick Triage must exercise the optimized engine under
            // the same completion deadline as the published package.
            var engine = Path.Combine(FixtureDirectory.Workspace, "target", "release", "vigor_scanner.exe");
            Assert.True(File.Exists(engine), "Build the live workflow engine first: cargo build --release -j 1");
            File.Copy(engine, Path.Combine(destination, "vigor_scanner.exe"));
        }
        return destination;

        void Copy(string relative)
        {
            var input = Path.Combine(source, relative);
            StorageGuard.RejectLinks(input);
            var output = Path.Combine(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(output)!);
            File.Copy(input, output);
        }
    }

    public static string EnginePath(string directory) => File.Exists(Path.Combine(directory, "engine", "vigor_scanner.exe"))
        ? Path.Combine(directory, "engine", "vigor_scanner.exe") : Path.Combine(directory, "vigor_scanner.exe");

    public AutomationElement Find(string id, TimeSpan? timeout = null) => Wait(() => FindNow(id), "control " + id, timeout);

    public AutomationElement? FindNow(string id) => FindNow(new PropertyCondition(AutomationElement.AutomationIdProperty, id));

    private AutomationElement? FindNow(Condition condition)
    {
        if (mainWindow?.FindFirst(TreeScope.Descendants, condition) is { } cached) return cached;
        foreach (var window in OwnWindows())
        {
            if (mainWindow is null && window.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.AutomationIdProperty, "NavScanButton")) is not null) mainWindow = window;
            var match = window.FindFirst(TreeScope.Descendants, condition);
            if (match is not null) return match;
        }
        return null;
    }

    // Resolve only windows belonging to the launched process. The UIA desktop
    // root can omit windows on an isolated test desktop; HWND providers still
    // exercise the real WPF and native-dialog automation interfaces.
    private IEnumerable<AutomationElement> OwnWindows()
    {
        var handles = new HashSet<nint>();
        process.Refresh();
        foreach (ProcessThread thread in process.Threads)
        {
            _ = EnumThreadWindows((uint)thread.Id, (window, context) =>
            {
                _ = GetWindowThreadProcessId(window, out var owner);
                if (owner == ProcessId && IsWindowVisible(window)) handles.Add(window);
                return true;
            }, 0);
        }
        foreach (var handle in handles)
        {
            AutomationElement? element = null;
            try { element = AutomationElement.FromHandle(handle); }
            catch (ElementNotAvailableException) { }
            if (element is not null) yield return element;
        }
    }

    public void Click(string id) => Invoke(Find(id));

    public void Invoke(AutomationElement element)
    {
        Assert.True(element.Current.IsEnabled, "Disabled control: " + element.Current.AutomationId);
        Record("Click " + element.Current.AutomationId + " (" + element.Current.Name + ") / " + element.Current.ControlType.ProgrammaticName + " / HWND " + element.Current.NativeWindowHandle);
        if (element.Current.ControlType == ControlType.Button && element.Current.NativeWindowHandle is var handle && handle != 0)
        {
            Assert.Equal(ProcessId, element.Current.ProcessId);
            // The managed Win32 UIA proxy synthesizes physical mouse input for
            // Invoke, which depends on the foreground desktop. BM_CLICK drives
            // the same real dialog button without focus or screen coordinates.
            Assert.True(PostMessageW(handle, 0x00F5, 0, 0), "Native button click failed: " + Marshal.GetLastPInvokeError());
            return;
        }
        var pattern = (InvokePattern)element.GetCurrentPattern(InvokePattern.Pattern);
        // Native modal dialogs may block Invoke until dismissed. Keep the driver
        // on its own thread and observe all invocation failures during polling.
        invocations.Add(Task.Run(pattern.Invoke));
    }

    public void Set(string id, string value) => ((ValuePattern)Find(id).GetCurrentPattern(ValuePattern.Pattern)).SetValue(value);

    public void VerifySettingError(string control, string message)
    {
        var label = new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text),
            new PropertyCondition(AutomationElement.NameProperty, message));
        Until(() => Find(control).Current.ItemStatus == message
            && Find("SettingsScroll").FindFirst(TreeScope.Descendants, label) is { Current.IsOffscreen: false },
            "visible inline validation and accessible status for " + control, TimeSpan.FromSeconds(10));
    }

    public string Text(string id)
    {
        var element = Find(id);
        return element.TryGetCurrentPattern(ValuePattern.Pattern, out var pattern)
            ? ((ValuePattern)pattern).Current.Value : element.Current.Name;
    }

    public void Select(string id) => ((SelectionItemPattern)Find(id).GetCurrentPattern(SelectionItemPattern.Pattern)).Select();

    public void Language(string name)
    {
        var combo = Find("LanguageBox");
        ((ExpandCollapsePattern)combo.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Expand();
        var item = Wait(() => combo.FindFirst(TreeScope.Descendants,
            new AndCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem),
                new PropertyCondition(AutomationElement.NameProperty, name))), "language option " + name);
        ((SelectionItemPattern)item.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
        ((ExpandCollapsePattern)combo.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Collapse();
    }

    public void Toggle(string id) => ((TogglePattern)Find(id).GetCurrentPattern(TogglePattern.Pattern)).Toggle();

    public void Confirm(bool yes)
    {
        // Standard Win32 MessageBox IDs are language-independent.
        var button = Find(yes ? "6" : "7");
        var dialog = TreeWalker.ControlViewWalker.GetParent(button);
        Assert.Equal(ControlType.Window, dialog.Current.ControlType);
        Invoke(button);
    }

    public void SaveReport(string path)
        => SaveFile("ExportButton", path, () => Text("NoticeText").Contains(path, StringComparison.OrdinalIgnoreCase));

    public void SaveIpLog(string path)
        => SaveFile("ExportNetworkLogButton", path, () => Text("NoticeText") == "Журнал IP сохранён.");

    private void SaveFile(string button, string path, Func<bool> completed)
    {
        Until(() => Find(button).Current.IsEnabled, "export available after inspection completion");
        Click(button);
        var filename = NativePathEdit();
        var value = (ValuePattern)filename.GetCurrentPattern(ValuePattern.Pattern);
        Until(() => value.Current.Value.StartsWith("Vigor-", StringComparison.Ordinal), "initialized Save dialog filename");
        var handle = filename.Current.NativeWindowHandle;
        Assert.NotEqual(0, handle);
        Assert.Equal(ProcessId, filename.Current.ProcessId);
        // IFileDialog caches its filename on edit notifications. WM_SETTEXT
        // (used by the managed ValuePattern proxy) can change the displayed
        // value without updating that cache. Character input also generates
        // the real edit notifications, including for Unicode paths.
        Assert.True(PostMessageW(handle, 0x00B1, 0, -1)); // EM_SETSEL: select all.
        Assert.True(PostMessageW(handle, 0x0102, 8, 0)); // WM_CHAR: backspace.
        foreach (var character in path) Assert.True(PostMessageW(handle, 0x0102, character, 0));
        Until(() => value.Current.Value == path, "native filename character input");
        Record("Set native Save filename: " + value.Current.Value);
        var dialog = TreeWalker.ControlViewWalker.GetParent(filename);
        while (dialog.Current.ControlType != ControlType.Window) dialog = TreeWalker.ControlViewWalker.GetParent(dialog);
        var save = Wait(() => dialog.FindFirst(TreeScope.Descendants,
            new AndCondition(new PropertyCondition(AutomationElement.AutomationIdProperty, "1"),
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button))), "native Save button");
        Invoke(save);
        // The completed staging file is published before the UI continuation.
        // Observe the success notice and restored controls before continuing.
        Until(() => File.Exists(path) && Find(button).Current.IsEnabled && completed(), "completed native export");
    }

    public void ChooseExclusions(bool folders, string? path)
    {
        Click("AddExclusionsButton");
        Click(folders ? "ExcludeFoldersMenuItem" : "ExcludeFilesMenuItem");
        var filename = NativePathEdit();
        Assert.Equal(ProcessId, filename.Current.ProcessId);
        var dialog = TreeWalker.ControlViewWalker.GetParent(filename);
        while (dialog.Current.ControlType != ControlType.Window) dialog = TreeWalker.ControlViewWalker.GetParent(dialog);
        if (path is not null)
        {
            var handle = filename.Current.NativeWindowHandle;
            Assert.NotEqual(0, handle);
            Assert.True(PostMessageW(handle, 0x00B1, 0, -1));
            Assert.True(PostMessageW(handle, 0x0102, 8, 0));
            foreach (var character in path) Assert.True(PostMessageW(handle, 0x0102, character, 0));
            Until(() => ((ValuePattern)filename.GetCurrentPattern(ValuePattern.Pattern)).Current.Value == path,
                "native exclusion path character input");
        }
        var button = Wait(() => dialog.FindFirst(TreeScope.Descendants,
            new AndCondition(new PropertyCondition(AutomationElement.AutomationIdProperty, path is null ? "2" : "1"),
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button))), "native exclusion dialog command");
        Invoke(button);
        Until(() => Find("AddExclusionsButton").Current.IsEnabled, "exclusion picker closed");
        // A folder is also a prefix of an already selected file. Wait for its
        // complete entry so the next dialog cannot overtake the UI continuation
        // that publishes the selection after ShowDialog returns.
        if (path is not null) Until(() => Text("ExclusionsBox")
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains(path, StringComparer.OrdinalIgnoreCase), "selected exclusion added");
        var kind = folders ? "folder" : "file";
        Record(path is null ? $"Cancelled native Explorer {kind} exclusion picker"
            : $"Selected native Explorer {kind} exclusion: " + path);
    }

    private AutomationElement NativePathEdit() => Wait(() =>
    {
        // Open, Save and folder dialogs expose different host IDs across
        // Windows versions. Select the real edit by the standard dialog IDs;
        // modern dialogs may instead wrap it in FileNameControlHost.
        foreach (var window in OwnWindows())
        {
            var edit = window.FindFirst(TreeScope.Descendants, new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit),
                new OrCondition(new PropertyCondition(AutomationElement.AutomationIdProperty, "1148"),
                    new PropertyCondition(AutomationElement.AutomationIdProperty, "1152"))));
            if (edit is not null) return edit;
            var host = window.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.AutomationIdProperty, "FileNameControlHost"));
            edit = host?.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));
            if (edit is not null) return edit;
        }
        return null;
    }, "native file or folder path edit");

    // Operations can verify the entire package, start a hardened engine and
    // stream a vault payload. Give that disk work a separate bounded budget;
    // Find/Wait retain their shorter deadline for locating individual controls.
    public void Until(Func<bool> condition, string description, TimeSpan? timeout = null) =>
        Wait(() => condition() ? new object() : null, description, timeout ?? TimeSpan.FromSeconds(60));

    public T Wait<T>(Func<T?> probe, string description, TimeSpan? timeout = null) where T : class
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < (timeout ?? TimeSpan.FromSeconds(20)))
        {
            Assert.False(process.HasExited, "Desktop exited while waiting for " + description);
            foreach (var task in invocations.Where(task => task.IsCompleted)) task.GetAwaiter().GetResult();
            try { if (probe() is { } result) return result; }
            catch (ElementNotAvailableException) { }
            Thread.Sleep(50);
        }
        throw new TimeoutException("Live desktop timed out waiting for " + description + ". Evidence: " + EvidenceDirectory);
    }

    public void Close()
    {
        try
        {
            Record("Requesting normal desktop close");
            var main = Find("NavScanButton");
            while (main.Current.ControlType != ControlType.Window) main = TreeWalker.ControlViewWalker.GetParent(main);
            ((WindowPattern)main.GetCurrentPattern(WindowPattern.Pattern)).Close();
            Assert.True(process.WaitForExit(10_000), "Desktop must close without terminating it.");
            Assert.Equal(0, process.ExitCode);
            Assert.True(Task.WhenAll(invocations).Wait(TimeSpan.FromSeconds(5)), "UI Automation invocations must finish.");
            Assert.Equal("", stderr.GetAwaiter().GetResult());
            Assert.Equal("", stdout.GetAwaiter().GetResult());
            passed = true;
            Record("Closed normally with exit code 0 and no stdout/stderr errors");
        }
        catch (Exception error)
        {
            // Keep the primary failure even if fixture cleanup later encounters
            // a still-mapped executable and throws a second exception.
            Record("Normal desktop close failed: " + error);
            throw;
        }
    }

    private void Kill()
    {
        try
        {
            if (process.HasExited) return;
            // Let the desktop cancel its engine through the existing pipe.
            // Tree termination reopens hardened children and may be denied.
            process.Refresh();
            if (process.MainWindowHandle != 0)
            {
                PostMessageW(process.MainWindowHandle, 0x0010, 0, 0); // WM_CLOSE
                if (process.WaitForExit(7_000)) return;
            }
            try { process.Kill(entireProcessTree: true); }
            catch (AggregateException)
            {
                // Preserve the original test failure; the launch-time root
                // handle still permits termination if child access is denied.
                if (!process.HasExited) process.Kill();
            }
        }
        catch (InvalidOperationException) { }
        catch (Win32Exception) { }
    }

    public void Dispose()
    {
        try
        {
            if (!passed && !process.HasExited)
            {
                var windows = OwnWindows();
                var controls = windows.Cast<AutomationElement>().SelectMany(window => window.FindAll(TreeScope.Descendants, Condition.TrueCondition).Cast<AutomationElement>());
                File.WriteAllLines(Path.Combine(EvidenceDirectory, "automation-tree.txt"), controls.Take(400)
                    .Select(element => $"{element.Current.ControlType.ProgrammaticName} | {element.Current.AutomationId} | {element.Current.Name[..Math.Min(element.Current.Name.Length, 1024)]}"));
            }
        }
        catch (ElementNotAvailableException) { }
        catch (InvalidOperationException) { }
        finally
        {
            watchdog.Dispose();
            Kill();
            process.WaitForExit(5_000);
            File.WriteAllText(Path.Combine(EvidenceDirectory, "result.json"), JsonSerializer.Serialize(new
            {
                passed, processId = ProcessId, steps,
                stdout = stdout.IsCompletedSuccessfully ? stdout.Result : "unavailable",
                stderr = stderr.IsCompletedSuccessfully ? stderr.Result : "unavailable"
            }, new JsonSerializerOptions { WriteIndented = true }));
            process.Dispose();
        }
    }
}
