using System.IO;
using System.Windows.Automation;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class VaultIntegrityTests
{
    [Fact]
    public async Task PackagedVaultRejectsStaleActionsWhileTheInstallationKeyIsLockedAndRecoversAfterUnlock()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var source = Path.Combine(fixture.Path, "review-\u6587\u4ef6.pdf.exe");
        var original = Enumerable.Repeat((byte)(0x37 ^ 0x5a), 65537).ToArray();
        File.WriteAllBytes(source, original);
        var client = new EngineClient(LiveDesktop.EnginePath(application), application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var contained = await client.QuarantineAsync(Assert.Single(report.Files), true);
        var reviewed = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(reviewed.Error);
        var key = Path.Combine(application, ".vigor", "quarantine.key");
        var keyBytes = File.ReadAllBytes(key);
        var container = File.ReadAllBytes(contained.Path);

        using (var held = File.Open(key, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var unavailable = Assert.Single((await client.ListVaultAsync()).Entries);
            Assert.Equal(reviewed.File, unavailable.File);
            Assert.False(string.IsNullOrWhiteSpace(unavailable.Error));
            Assert.Empty(unavailable.Sha256);
            Assert.Empty(unavailable.OriginalPath);
            Assert.Null(unavailable.ReviewedScore);
            Assert.Null(unavailable.QuarantinedAtUnixMs);
            await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(reviewed, new()));
            await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed, true, true));
            await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed, false, true));
            Assert.False(File.Exists(source));
            Assert.Equal(container, File.ReadAllBytes(contained.Path));
        }

        var recovered = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(recovered.Error);
        Assert.Equal(reviewed.Sha256, recovered.Sha256);
        Assert.True((await client.InspectVaultAsync(recovered, new())).PayloadVerified);
        Assert.False(File.Exists(source));
        await client.VaultActionAsync(recovered, true, true);
        Assert.Equal(original, File.ReadAllBytes(source));
        Assert.Equal(container, File.ReadAllBytes(contained.Path));
        await client.VaultActionAsync(recovered, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries);
        Assert.Equal(keyBytes, File.ReadAllBytes(key));
    }

    [Fact]
    public async Task RealDesktopShowsCorruptPayloadAsAnErrorBeforeInspectionAndDisablesActions()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var source = Path.Combine(fixture.Path, "review.pdf.exe");
        File.WriteAllBytes(source, Enumerable.Repeat((byte)(0x3c ^ 0x5a), 65537).ToArray());
        var client = new EngineClient(LiveDesktop.EnginePath(application), application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var contained = await client.QuarantineAsync(Assert.Single(report.Files), true);
        var corrupt = File.ReadAllBytes(contained.Path);
        corrupt[^1] ^= 1;
        File.WriteAllBytes(contained.Path, corrupt);

        using var ui = new LiveDesktop(application);
        ui.Invoke(ui.Find("AcceptButton", TimeSpan.FromSeconds(60)));
        ui.Until(() => ui.Find("ScanButton").Current.IsEnabled, "first-launch initialization");
        ui.Click("NavVaultButton");
        var grid = ui.Find("VaultGrid");
        var row = ui.Wait(() => grid.Current.IsEnabled && !grid.Current.IsOffscreen
            ? grid.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem))
            : null, "corrupt vault listing");
        ui.Until(() => RowTexts().Any(text => text.Contains("SHA-256", StringComparison.Ordinal)),
            "payload verification error displayed before selection");
        Assert.DoesNotContain("В карантине", RowTexts());
        Assert.DoesNotContain("Quarantined", RowTexts());
        ((SelectionItemPattern)row.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
        var russian = new UiText { Language = "ru" };
        ui.Until(() => ui.Text("InspectionState") == russian["VaultHashMismatch"], "damaged container explanation");
        Assert.Equal(russian["VaultUnverified"], ui.Text("VaultStatusText"));
        Assert.Equal(russian["VaultContainer"], ui.Text("VaultPathText"));
        ui.Click("CloseInspectorButton");
        ui.Until(() => !ui.Find("VaultGrid").Current.IsOffscreen, "returned to damaged vault item");
        Assert.True(((SelectionItemPattern)row.GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected);
        ui.Until(() => !ui.Find("InspectVaultButton").Current.IsEnabled
            && !ui.Find("RestoreVaultButton").Current.IsEnabled
            && !ui.Find("DeleteVaultButton").Current.IsEnabled, "corrupt vault actions disabled");
        Assert.False(File.Exists(source));
        Assert.Equal(corrupt, File.ReadAllBytes(contained.Path));
        ui.Record("Corruption beyond preview displayed as an error before inspection; all vault actions disabled; bytes preserved");
        ui.Close();

        IEnumerable<string> RowTexts() => row.FindAll(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
            .Cast<AutomationElement>().Select(element => element.Current.Name);
    }

    [Fact]
    public async Task ListingRejectsCorruptionBeyondPreviewAndKeyLossBeforeAnyInspection()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(application);
        var source = Path.Combine(fixture.Path, "review.pdf.exe");
        var content = Enumerable.Repeat((byte)(0x3c ^ 0x5a), 65537).ToArray();
        File.WriteAllBytes(source, content);
        var client = new EngineClient(Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe"), application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var contained = await client.QuarantineAsync(Assert.Single(report.Files), true);
        var saved = File.ReadAllBytes(contained.Path);
        var key = Path.Combine(application, ".vigor", "quarantine.key");
        Assert.True(File.Exists(key));
        var healthy = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(healthy.Error);

        var corrupt = (byte[])saved.Clone();
        corrupt[^1] ^= 1;
        File.WriteAllBytes(contained.Path, corrupt);
        var damaged = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.NotNull(damaged.Error);
        Assert.Empty(damaged.Sha256);
        Assert.Empty(damaged.OriginalPath);
        Assert.Contains("SHA-256", damaged.Error);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.VaultActionAsync(damaged, true, true));
        Assert.False(File.Exists(source));
        Assert.Equal(corrupt, File.ReadAllBytes(contained.Path));

        File.WriteAllBytes(contained.Path, saved);
        File.Move(key, key + ".saved");
        try
        {
            var unavailable = Assert.Single((await client.ListVaultAsync()).Entries);
            Assert.NotNull(unavailable.Error);
            Assert.False(File.Exists(key)); // Reads must never generate a replacement key.
            await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(healthy, new()));
            Assert.False(File.Exists(source));
        }
        finally { File.Move(key + ".saved", key); }

        var recovered = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(recovered.Error);
        await client.VaultActionAsync(recovered, true, true);
        Assert.Equal(content, File.ReadAllBytes(source));
        Assert.Equal(saved, File.ReadAllBytes(contained.Path));
        await client.VaultActionAsync(recovered, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries);
    }
}
