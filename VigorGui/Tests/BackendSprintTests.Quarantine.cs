using System.IO;
using System.Text.Json;
using Xunit;

namespace VigorGui.Tests;

public sealed partial class BackendSprintTests
{
    [Fact]
    public async Task PackagedBackendHelpersPreserveVaultAndSourcesWhenInstallationKeyIsUnavailable()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var engine = LiveDesktop.EnginePath(application);
        var source = fixture.Write("original.bin", "ordinary synthetic content");
        var original = File.ReadAllBytes(source);
        var pin = DigestBytes(original);
        var directory = Path.Combine(fixture.Path, "vault");
        var accepted = await Run(engine, fixture.Path, "vault", "quarantine", "--directory", directory,
            "--file", source, "--sha256", pin, "--score", "60", "--confirm");
        Assert.True(accepted.Code == 0, accepted.Error);
        using var json = JsonDocument.Parse(accepted.Output);
        var container = json.RootElement.GetProperty("path").GetString()!;
        var saved = File.ReadAllBytes(container);
        var keyPath = Path.Combine(fixture.Path, ".vigor", "quarantine.key");
        var key = File.ReadAllBytes(keyPath);
        var pending = fixture.Write("pending.bin", "another ordinary synthetic file");
        var pendingBytes = File.ReadAllBytes(pending);

        // Test the exact packaged CLI across process boundaries. Reads and failed
        // writes must never silently replace the only key for an existing vault.
        File.Delete(keyPath);
        foreach (var missing in new[] { true, false })
        {
            byte[] damaged = [(byte)(0x41 ^ 0x5a)];
            if (!missing) File.WriteAllBytes(keyPath, damaged);
            var listing = await Run(engine, fixture.Path, "vault", "list", "--directory", directory);
            Assert.True(listing.Code == 0, listing.Error);
            using var document = JsonDocument.Parse(listing.Output);
            var entry = Assert.Single(document.RootElement.GetProperty("entries").EnumerateArray());
            Assert.False(string.IsNullOrEmpty(entry.GetProperty("error").GetString()));
            Assert.False(entry.TryGetProperty("sha256", out _));
            Assert.False(entry.TryGetProperty("original_path", out _));
            foreach (var action in new[] { "inspect", "restore", "delete" })
            {
                string[] args = ["vault", action, "--directory", directory, "--file", Path.GetFileName(container), "--sha256", pin];
                var refused = await Run(engine, fixture.Path, action == "inspect" ? args : [.. args, "--confirm"]);
                Assert.NotEqual(0, refused.Code);
                Assert.Equal("", refused.Output);
                Assert.False(File.Exists(source));
                Assert.Equal(saved, File.ReadAllBytes(container));
            }
            var rejected = await Run(engine, fixture.Path, "vault", "quarantine", "--directory", directory,
                "--file", pending, "--sha256", DigestBytes(pendingBytes), "--confirm");
            Assert.NotEqual(0, rejected.Code);
            Assert.Equal("", rejected.Output);
            Assert.Equal(pendingBytes, File.ReadAllBytes(pending));
            Assert.Single(Directory.GetFiles(directory));
            if (missing) Assert.False(File.Exists(keyPath));
            else Assert.Equal(damaged, File.ReadAllBytes(keyPath));
        }
        File.WriteAllBytes(keyPath, key);
        var restored = await Run(engine, fixture.Path, "vault", "restore", "--directory", directory,
            "--file", Path.GetFileName(container), "--sha256", pin, "--confirm");
        Assert.True(restored.Code == 0, restored.Error);
        Assert.Equal(original, File.ReadAllBytes(source));
        Assert.Equal(saved, File.ReadAllBytes(container));
        Assert.Equal(key, File.ReadAllBytes(keyPath));
    }

    [Fact]
    public async Task PackagedBackendHelpersRejectLockedAndUnreviewedQuarantineSourcesAndAllowRetry()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var engine = LiveDesktop.EnginePath(application);
        var source = fixture.Write("отчёт-文件\u202e.bin", "ordinary synthetic content");
        var original = File.ReadAllBytes(source);
        var pin = DigestBytes(original);
        var directory = Path.Combine(fixture.Path, "not-created", "vault");
        string[] args = ["vault", "quarantine", "--directory", directory, "--file", source, "--sha256", pin];

        var unconfirmed = await Run(engine, fixture.Path, args);
        Assert.NotEqual(0, unconfirmed.Code);
        Assert.Equal("", unconfirmed.Output);
        Assert.False(Directory.Exists(Path.GetDirectoryName(directory)));
        var attributes = File.GetAttributes(source);
        try
        {
            File.SetAttributes(source, attributes | FileAttributes.ReadOnly);
            var readOnly = await Run(engine, fixture.Path, [.. args, "--confirm"]);
            Assert.NotEqual(0, readOnly.Code);
            Assert.Equal("", readOnly.Output);
            Assert.Equal(original, File.ReadAllBytes(source));
            Assert.True(File.GetAttributes(source).HasFlag(FileAttributes.ReadOnly));
            Assert.False(Directory.Exists(Path.GetDirectoryName(directory)));
        }
        finally { File.SetAttributes(source, attributes); }
        using (var held = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var locked = await Run(engine, fixture.Path, [.. args, "--confirm"]);
            Assert.NotEqual(0, locked.Code);
            Assert.Equal("", locked.Output);
            Assert.False(Directory.Exists(Path.GetDirectoryName(directory)));
        }
        Assert.Equal(original, File.ReadAllBytes(source));

        // A reviewed path is insufficient when its content changes. Even a
        // same-length replacement must remain intact and leave no container.
        var changed = original.Select(value => (byte)(value ^ 0x5a)).ToArray();
        File.WriteAllBytes(source, changed);
        var stale = await Run(engine, fixture.Path, [.. args, "--confirm"]);
        Assert.NotEqual(0, stale.Code);
        Assert.Equal("", stale.Output);
        Assert.Equal(changed, File.ReadAllBytes(source));
        Assert.Empty(Directory.GetFiles(directory));

        File.WriteAllBytes(source, original);
        // Analysis can succeed while another reader denies source deletion.
        // Roll back the verified container and allow retry after that reader exits.
        using (var held = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var removalDenied = await Run(engine, fixture.Path, [.. args, "--confirm"]);
            Assert.NotEqual(0, removalDenied.Code);
            Assert.Equal("", removalDenied.Output);
            Assert.Equal(original, File.ReadAllBytes(source));
            Assert.Empty(Directory.GetFiles(directory));
        }
        var accepted = await Run(engine, fixture.Path, [.. args, "--confirm"]);
        Assert.True(accepted.Code == 0, accepted.Error);
        using var json = JsonDocument.Parse(accepted.Output);
        var container = json.RootElement.GetProperty("path").GetString()!;
        Assert.Equal(Assert.Single(Directory.GetFiles(directory, "*.vq")), container);
        Assert.False(File.Exists(source));
        var restored = await Run(engine, fixture.Path, "vault", "restore", "--directory", directory,
            "--file", Path.GetFileName(container), "--sha256", pin, "--confirm");
        Assert.True(restored.Code == 0, restored.Error);
        Assert.Equal(original, File.ReadAllBytes(source));
        Assert.True(File.Exists(container));
        // Key storage follows the selected vault's installation directory,
        // independently of the executable's working directory.
        Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(directory)!, ".vigor", "quarantine.key")));
    }

    [Fact]
    public async Task PackagedBackendHelpersVerifyTheWholeVaultBeforeRestoreOrPermanentDeletion()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var engine = LiveDesktop.EnginePath(application);
        var source = Path.Combine(fixture.Path, "boundary-文件.bin");
        // Inert masked bytes span both the preview and a streaming boundary.
        var original = Enumerable.Repeat((byte)(0x3c ^ 0x5a), 65537).ToArray();
        File.WriteAllBytes(source, original);
        var pin = DigestBytes(original);
        var directory = Path.Combine(fixture.Path, "vault");
        var accepted = await Run(engine, fixture.Path, "vault", "quarantine", "--directory", directory,
            "--file", source, "--sha256", pin, "--score", "60", "--confirm");
        Assert.True(accepted.Code == 0, accepted.Error);
        using var json = JsonDocument.Parse(accepted.Output);
        var container = json.RootElement.GetProperty("path").GetString()!;
        var saved = File.ReadAllBytes(container);
        Assert.False(File.Exists(source));

        foreach (var action in new[] { "inspect", "restore", "delete" })
        {
            string[] args = ["vault", action, "--directory", directory, "--file", Path.GetFileName(container),
                "--sha256", new string('0', 64)];
            var unreviewed = await Run(engine, fixture.Path, action == "inspect" ? args : [.. args, "--confirm"]);
            Assert.NotEqual(0, unreviewed.Code);
            Assert.Equal("", unreviewed.Output);
            Assert.False(File.Exists(source));
            Assert.Equal(saved, File.ReadAllBytes(container));
            Assert.Single(Directory.GetFiles(directory));
        }

        // A different, fully authenticated item must also fail the original
        // review pin. Keep it in a sibling vault with the same installation key
        // so rejection cannot be attributed to corruption or a foreign key.
        var replacementSource = fixture.Write("replacement.bin", "different ordinary synthetic content");
        var replacementBytes = File.ReadAllBytes(replacementSource);
        var replacementPin = DigestBytes(replacementBytes);
        var replacementVault = Path.Combine(fixture.Path, "replacement-vault");
        var replacement = await Run(engine, fixture.Path, "vault", "quarantine", "--directory", replacementVault,
            "--file", replacementSource, "--sha256", replacementPin, "--confirm");
        Assert.True(replacement.Code == 0, replacement.Error);
        using var replacementJson = JsonDocument.Parse(replacement.Output);
        var replacementContainer = replacementJson.RootElement.GetProperty("path").GetString()!;
        var authenticated = File.ReadAllBytes(replacementContainer);
        File.WriteAllBytes(container, authenticated);
        var verifiedReplacement = await Run(engine, fixture.Path, "vault", "inspect", "--directory", directory,
            "--file", Path.GetFileName(container), "--sha256", replacementPin);
        Assert.True(verifiedReplacement.Code == 0, verifiedReplacement.Error);
        foreach (var action in new[] { "inspect", "restore", "delete" })
        {
            var refused = await Action(action);
            Assert.NotEqual(0, refused.Code);
            Assert.Equal("", refused.Output);
            Assert.False(File.Exists(source));
            Assert.False(File.Exists(replacementSource));
            Assert.Equal(authenticated, File.ReadAllBytes(container));
            Assert.Equal(authenticated, File.ReadAllBytes(replacementContainer));
            Assert.Single(Directory.GetFiles(directory));
        }
        File.WriteAllBytes(container, saved);

        var corrupt = (byte[])saved.Clone();
        corrupt[^1] ^= 1;
        File.WriteAllBytes(container, corrupt);
        var listing = await Run(engine, fixture.Path, "vault", "list", "--directory", directory);
        Assert.True(listing.Code == 0, listing.Error);
        using (var document = JsonDocument.Parse(listing.Output))
        {
            var damaged = Assert.Single(document.RootElement.GetProperty("entries").EnumerateArray());
            Assert.Contains("SHA-256", damaged.GetProperty("error").GetString());
            Assert.False(damaged.TryGetProperty("sha256", out _));
            Assert.False(damaged.TryGetProperty("original_path", out _));
        }
        foreach (var action in new[] { "inspect", "restore", "delete" })
        {
            var result = await Action(action);
            Assert.NotEqual(0, result.Code);
            Assert.Equal("", result.Output);
            Assert.False(File.Exists(source));
            Assert.Equal(corrupt, File.ReadAllBytes(container));
            Assert.Single(Directory.GetFiles(directory));
        }

        File.WriteAllBytes(container, saved);
        using (var held = new FileStream(container, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var locked = await Action("restore");
            Assert.NotEqual(0, locked.Code);
            Assert.Equal("", locked.Output);
            Assert.False(File.Exists(source));
        }
        // A collision must preserve both files, and releasing the lock must
        // leave the exact reviewed vault usable without rescanning the source.
        File.WriteAllBytes(source, [(byte)(0x41 ^ 0x5a)]);
        var collision = await Action("restore");
        Assert.NotEqual(0, collision.Code);
        Assert.Equal("", collision.Output);
        Assert.Equal(new byte[] { 0x41 ^ 0x5a }, File.ReadAllBytes(source));
        Assert.Equal(saved, File.ReadAllBytes(container));
        File.Delete(source);
        var restored = await Action("restore");
        Assert.True(restored.Code == 0, restored.Error);
        Assert.Equal(original, File.ReadAllBytes(source));
        Assert.Equal(saved, File.ReadAllBytes(container));
        var deleted = await Action("delete");
        Assert.True(deleted.Code == 0, deleted.Error);
        Assert.False(File.Exists(container));
        Assert.Empty(Directory.GetFiles(directory));
        Assert.Equal(original, File.ReadAllBytes(source));
        Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(directory)!, ".vigor", "quarantine.key")));

        Task<(int Code, string Output, string Error)> Action(string action)
        {
            string[] args = ["vault", action, "--directory", directory, "--file", Path.GetFileName(container), "--sha256", pin];
            return Run(engine, fixture.Path, action == "inspect" ? args : [.. args, "--confirm"]);
        }
    }
}
