using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class SystemSecurityTests
{
    [Fact]
    public void CatalogSelectionChecksLaterCandidatesAndDisposesWithinItsBudget()
    {
        var failure = unchecked((int)0x800B0109);
        Assert.Null(CatalogTrust.SelectResult([]));
        Assert.Equal(failure, CatalogTrust.SelectResult([failure, unchecked((int)0x800B0101)]));
        var visited = 0;
        var disposed = false;
        foreach (var trustedAt in new[] { 1, 3, 64 })
        {
            visited = 0; disposed = false;
            Assert.Equal(0, CatalogTrust.SelectResult(Candidates(trustedAt)));
            Assert.Equal(trustedAt, visited);
            Assert.True(disposed);
        }
        visited = 0; disposed = false;
        Assert.Equal(failure, CatalogTrust.SelectResult(Candidates(65)));
        Assert.Equal(64, visited);
        Assert.True(disposed);

        IEnumerable<int> Candidates(int trustedAt)
        {
            try
            {
                while (true) yield return ++visited == trustedAt ? 0 : failure;
            }
            finally { disposed = true; }
        }
    }

    [Fact]
    public void DaclPreservesEveryExistingAceAndIsIdempotent()
    {
        var original = new RawSecurityDescriptor("O:SYG:SYD:(A;;GA;;;SY)(A;;GR;;;BU)");
        var bytes = new byte[original.BinaryLength]; original.GetBinaryForm(bytes, 0);
        var protectedBytes = ProcessAccessGuard.Harden(bytes);
        var hardened = new RawSecurityDescriptor(protectedBytes, 0);
        Assert.Equal(original.Owner, hardened.Owner); Assert.Equal(original.Group, hardened.Group);
        Assert.Equal(original.ControlFlags, hardened.ControlFlags);
        Assert.Equal(original.DiscretionaryAcl!.Count + 1, hardened.DiscretionaryAcl!.Count);
        var deny = Assert.IsType<CommonAce>(hardened.DiscretionaryAcl[0]);
        Assert.Equal(AceQualifier.AccessDenied, deny.AceQualifier);
        Assert.Equal(new SecurityIdentifier(WellKnownSidType.WorldSid, null), deny.SecurityIdentifier);
        Assert.Equal(ProcessAccessGuard.BlockedRights, deny.AccessMask);
        Assert.Equal(1, deny.AccessMask & 1); // new external termination handles denied
        Assert.Equal(0, deny.AccessMask & (0x100000 | 0x1000 | 0x400 | 0x40000));
        for (var i = 0; i < original.DiscretionaryAcl.Count; i++)
            Assert.Equal(original.DiscretionaryAcl[i], hardened.DiscretionaryAcl[i + 1]);
        Assert.Equal(protectedBytes, ProcessAccessGuard.Harden(protectedBytes));
        // An existing deny after an allow-all entry cannot prove effective
        // protection. Add a leading deny and leave the original ACL intact.
        var misordered = new RawSecurityDescriptor("O:SYG:SYD:(A;;GA;;;WD)(D;;0x86A;;;WD)");
        var misorderedBytes = new byte[misordered.BinaryLength]; misordered.GetBinaryForm(misorderedBytes, 0);
        var reorderedBytes = ProcessAccessGuard.Harden(misorderedBytes);
        var effective = new RawSecurityDescriptor(reorderedBytes, 0);
        Assert.Equal(3, effective.DiscretionaryAcl!.Count);
        Assert.Equal(AceQualifier.AccessDenied, Assert.IsType<CommonAce>(effective.DiscretionaryAcl[0]).AceQualifier);
        for (var i = 0; i < misordered.DiscretionaryAcl!.Count; i++)
            Assert.Equal(misordered.DiscretionaryAcl[i], effective.DiscretionaryAcl[i + 1]);
        Assert.Equal(reorderedBytes, ProcessAccessGuard.Harden(reorderedBytes));
        // A conditional deny may evaluate false and cannot stand in for the
        // unconditional protection we require. Preserve it and add our ACE.
        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var conditionalAcl = new RawAcl(GenericAcl.AclRevisionDS, 1);
        conditionalAcl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied,
            ProcessAccessGuard.BlockedRights, world, true, null));
        var conditional = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent, world, world, null, conditionalAcl);
        var conditionalBytes = new byte[conditional.BinaryLength]; conditional.GetBinaryForm(conditionalBytes, 0);
        var unconditional = new RawSecurityDescriptor(ProcessAccessGuard.Harden(conditionalBytes), 0);
        Assert.Equal(2, unconditional.DiscretionaryAcl!.Count);
        Assert.False(Assert.IsType<CommonAce>(unconditional.DiscretionaryAcl[0]).IsCallback);
        Assert.Equal(conditionalAcl[0], unconditional.DiscretionaryAcl[1]);
        var missing = new RawSecurityDescriptor(ControlFlags.None, null, null, null, null);
        var missingBytes = new byte[missing.BinaryLength]; missing.GetBinaryForm(missingBytes, 0);
        Assert.Throws<InvalidDataException>(() => ProcessAccessGuard.Harden(missingBytes));
    }

    [Fact]
    public void NonzeroTrustResultsNeverGrantTrust()
    {
        uint state = 0x80000000;
        for (var index = 0; index < 4096; index++)
        {
            state = unchecked(state * 1664525 + 1013904223);
            if (state != 0) Assert.NotEqual("valid", AuthenticodeVerifier.Classify(unchecked((int)state)));
        }
    }

    [Theory]
    [InlineData(0u, "valid")]
    [InlineData(0x800B0100u, "unsigned")]
    [InlineData(0x800B0003u, "unsupported")]
    [InlineData(0x80096010u, "digest_mismatch")]
    [InlineData(0x800B0109u, "untrusted")]
    [InlineData(0x800B0101u, "expired")]
    [InlineData(0x800B010Cu, "revoked")]
    [InlineData(0x80092010u, "revoked")]
    [InlineData(0x800B0111u, "distrusted")]
    [InlineData(0x80096004u, "invalid")]
    [InlineData(0x80070005u, "verification_error")]
    public void WindowsTrustOutcomesRemainDistinct(uint result, string expected) =>
        Assert.Equal(expected, AuthenticodeVerifier.Classify(unchecked((int)result)));

    [Fact]
    public void OversizedInputsAreRejectedBeforeNativeTrustVerification()
    {
        using var fixture = new FixtureDirectory();
        var path = Path.Combine(fixture.Path, "oversized.bin");
        const long length = 128L * 1024 * 1024 + 1;
        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            output.SetLength(length);
        Assert.Throws<InvalidDataException>(() => AuthenticodeVerifier.Verify(path));
        Assert.Equal(length, new FileInfo(path).Length);
        Assert.Single(Directory.GetFiles(fixture.Path));
    }

    [Fact]
    public void UnsignedInertFileMissingFileDirectoryAndStreamsNeverGainTrust()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("ordinary.txt", "ordinary synthetic text");
        Assert.Equal("unsupported", AuthenticodeVerifier.Verify(path).Status);
        Assert.Equal("UnsignedLabel", FileFactsReader.Read(new() { Path = path }).SignatureKey);
        var unsigned = AuthenticodeVerifier.Verify(Path.Combine(AppContext.BaseDirectory, "VigorScanner.exe"));
        Assert.Equal("unsigned", unsigned.Status);
        Assert.Null(unsigned.Signer);
        Assert.Throws<FileNotFoundException>(() => AuthenticodeVerifier.Verify(Path.Combine(fixture.Path, "missing.exe")));
        Assert.Throws<InvalidDataException>(() => AuthenticodeVerifier.Verify(fixture.Path));
        Assert.Throws<InvalidDataException>(() => AuthenticodeVerifier.Verify(path + ":stream"));
        foreach (var name in new[] { "NUL", "CON", "COM1", "LPT9.txt" })
        {
            // Path.GetFullPath may expand DOS devices to a device namespace
            // before the verifier's own regular-file validation runs.
            var error = Record.Exception(() => AuthenticodeVerifier.Verify(Path.Combine(fixture.Path, name)));
            Assert.True(error is ArgumentException or InvalidDataException, $"Device name {name} must be rejected: {error}");
        }
        Assert.Throws<ArgumentException>(() => AuthenticodeVerifier.Verify(@"\\.\pipe\vigor-inert"));
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Assert.Throws<IOException>(() => AuthenticodeVerifier.Verify(path));
    }

    [Fact]
    public void AlteredWorkspaceCopyCannotRetainTheOriginalWindowsSigner()
    {
        using var fixture = new FixtureDirectory();
        var source = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        var before = Digest(source);
        var copy = Path.Combine(fixture.Path, "inert-copy.exe");
        File.Copy(source, copy);
        var verified = AuthenticodeVerifier.Verify(copy);
        Assert.Equal("valid", verified.Status);
        var file = new FileResult { Path = copy, Status = new() { Kind = "scanned" }, Hashes = new() { Sha256 = before } };
        var facts = FileFactsReader.Read(file);
        Assert.Equal(verified.Signer!.Name, facts.Publisher);
        // Synthetic feed observation only. The signed image remains untouched.
        file.Findings.Add(new() { Engine = "hash-db", RuleId = "db.certificate.sha256" });
        ScanContext.Enrich(new() { Files = [file] }, new(), _ => verified, CancellationToken.None);
        Assert.Equal("cscb_blocked", file.Signature.Status);
        Assert.Null(file.Signature.Publisher);
        var blocked = FileFactsReader.Read(file);
        Assert.Equal("SignatureBlocked", blocked.SignatureKey);
        Assert.Empty(blocked.Publisher);
        foreach (var language in new[] { "en", "ru" })
        {
            var ui = new UiText { Language = language };
            Assert.Contains($"({verified.Signer.Name})", facts.SignatureDescription(ui));
            Assert.Contains("CSCB", blocked.SignatureDescription(ui));
            Assert.Equal(blocked.SignatureDescription(ui), ScanContextText.Signature(file.Signature, language));
            Assert.NotEqual(ui["SignatureRevoked"], ui["SignatureBlocked"]);
        }
        // Alter only a reserved DOS-header byte. Never execute this fixture.
        using (var output = new FileStream(copy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            output.Position = 0x20;
            var value = output.ReadByte();
            output.Position = 0x20;
            output.WriteByte((byte)(value ^ 1));
        }
        var altered = AuthenticodeVerifier.Verify(copy);
        Assert.NotEqual("valid", altered.Status);
        Assert.Null(altered.Signer);
        Assert.False(string.Equals(before, altered.Sha256, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(before, Digest(source));
    }

    [Fact]
    public void EmbeddedSignerMatchesTheActualLeafAndDigestTamperingRemovesSignerIdentity()
    {
        using var fixture = new FixtureDirectory();
        var runtime = System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory();
        var path = Path.GetFullPath(Path.Combine(runtime, "..", "..", "..", "dotnet.exe"));
        using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var verified = AuthenticodeVerifier.Verify(path);
        Assert.Equal("valid", verified.Status);
        Assert.Equal("embedded", verified.SignatureKind);
        var signer = Assert.IsType<AuthenticodeSigner>(verified.Signer);
        // Independently extract the embedded certificate to distinguish the
        // verified primary leaf from its issuer or timestamp countersigner.
        using var certificate = X509Certificate.CreateFromSignedFile(path);
        Assert.Equal(certificate.Subject, signer.Subject);
        Assert.Equal(certificate.Issuer, signer.Issuer);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData())), signer.Sha256, ignoreCase: true);
        var copy = Path.Combine(fixture.Path, "inert-embedded-copy.exe");
        File.Copy(path, copy);
        using (var output = new FileStream(copy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            output.Position = 0x20;
            var value = output.ReadByte();
            output.Position = 0x20;
            output.WriteByte((byte)(value ^ 1));
        }
        var altered = AuthenticodeVerifier.Verify(copy);
        Assert.Equal("digest_mismatch", altered.Status);
        var facts = FileFactsReader.Read(new() { Path = copy });
        Assert.Equal("SignatureInvalid", facts.SignatureKey);
        Assert.Empty(facts.Publisher);
        Assert.Null(altered.Signer);
        Assert.Equal(verified.Sha256, Digest(path), ignoreCase: true);
    }

    [Fact]
    public async Task SignedWindowsApplicationsRetainZeroScoreInEveryProfileAndVerifiedBytesStayUnchanged()
    {
        using var fixture = new FixtureDirectory();
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        // Read real system apps in place; never copy, modify or execute targets.
        var paths = new[] { "System32/cmd.exe", "System32/WindowsPowerShell/v1.0/powershell.exe",
            "System32/notepad.exe", "System32/reg.exe", "System32/whoami.exe" }
            .Select(name => Path.Combine(windows, name)).ToArray();
        foreach (var path in paths)
        {
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var before = Digest(path);
            var verification = AuthenticodeVerifier.Verify(path);
            Assert.True(verification.Status == "valid", $"{path}: {verification}");
            Assert.Equal(before, verification.Sha256, ignoreCase: true);
            Assert.Contains(verification.SignatureKind, new[] { "embedded", "catalog" });
            var signer = Assert.IsType<AuthenticodeSigner>(verification.Signer);
            Assert.Contains("Microsoft", signer.Name, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Microsoft", signer.Subject, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(signer.Issuer));
            Assert.False(string.IsNullOrWhiteSpace(signer.SerialNumber));
            Assert.Matches("^[a-f0-9]{64}$", signer.Sha256);
            foreach (var mode in new[] { ScanMode.Quick, ScanMode.Custom, ScanMode.Deep })
            {
                // Explicit paths are necessary: the GUI Quick mode inventories
                // the host and intentionally replaces user-supplied targets.
                var start = new ProcessStartInfo(engine) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = fixture.Path };
                foreach (var arg in new[] { "scan", path, "--profile", mode switch { ScanMode.Quick => "quick", ScanMode.Deep => "deep", _ => "smart" }, "--no-forge", "--json", "-" }) start.ArgumentList.Add(arg);
                using var child = Process.Start(start)!;
                var output = child.StandardOutput.ReadToEndAsync(); var errors = child.StandardError.ReadToEndAsync();
                await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
                Assert.True(child.ExitCode == 0, await errors);
                var report = JsonSerializer.Deserialize<ScanReport>(await output, WireJson.Options)!;
                var file = Assert.Single(report.Files);
                Assert.Equal("scanned", file.Status.Kind);
                Assert.True(file.Score == 0, $"{path} ({mode}): {string.Join(", ", file.Findings.Select(f => f.RuleId))}");
                Assert.Equal(before, file.Hashes!.Sha256, ignoreCase: true);
            }
            Assert.Equal(before, Digest(path));
        }
    }

    [Fact]
    public async Task PublishedStyleSignatureHelperReturnsStructuredJsonAndExitsWithoutOpeningAWindow()
    {
        using var fixture = new FixtureDirectory();
        var file = fixture.Write("ordinary.txt", "ordinary synthetic text");
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "VigorScanner.exe"))
            { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = fixture.Path };
        start.ArgumentList.Add("--verify-authenticode"); start.ArgumentList.Add(file);
        using var child = Process.Start(start)!;
        var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(child.ExitCode == 0, await stderr);
        using var result = JsonDocument.Parse(await stdout);
        Assert.Equal("unsupported", result.RootElement.GetProperty("status").GetString());
        Assert.Equal(file, result.RootElement.GetProperty("path").GetString());
        Assert.Equal(Digest(file), result.RootElement.GetProperty("sha256").GetString(), ignoreCase: true);
        Assert.Equal("none", result.RootElement.GetProperty("signature_kind").GetString());
        Assert.Equal(JsonValueKind.Null, result.RootElement.GetProperty("signer").ValueKind);
    }

    private static string Digest(string path)
    {
        using var input = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(input));
    }
}
