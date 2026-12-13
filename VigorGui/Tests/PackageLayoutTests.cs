using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class PackageLayoutTests
{
    [Theory]
    [InlineData("CON")]
    [InlineData("rules/NUL.txt")]
    [InlineData("engine/AuX.dll")]
    [InlineData("data/PRN .bin")]
    [InlineData("CONIN$")]
    [InlineData("CONOUT$")]
    [InlineData("rules/COM1.bin")]
    [InlineData("rules/LPT9")]
    [InlineData("rules/COM¹.txt")]
    [InlineData("rules/LPT².txt")]
    [InlineData("rules/COM³.txt")]
    public void DeviceAliasesAreRejectedBeforeOpeningAnyResource(string name)
    {
        using var fixture = new FixtureDirectory();
        var pins = PackagePins(fixture);
        pins[name] = new string('0', 64);
        fixture.Write("integrity.json", JsonSerializer.Serialize(pins));
        var error = Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        Assert.Equal("Invalid or duplicate integrity manifest entry.", error.Message);
    }

    [Theory]
    [InlineData("rules/console.txt")]
    [InlineData("rules/COM10.txt")]
    [InlineData("rules/LPT0.txt")]
    public void OrdinaryNamesSharingDevicePrefixesRemainSupported(string name)
    {
        using var fixture = new FixtureDirectory();
        var pins = PackagePins(fixture);
        pins[name] = Digest(fixture.Write(name, "inert resource"));
        fixture.Write("integrity.json", JsonSerializer.Serialize(pins));
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
    }

    [Theory]
    [InlineData(".recovery/rules/builtin.pack.xor")]
    [InlineData(".RECOVERY/rules/builtin.pack.xor")]
    [InlineData(".recovery\\rules\\builtin.pack.xor")]
    [InlineData(".recovery/./rules/builtin.pack.xor")]
    [InlineData(".recovery/rules/../rules/builtin.pack.xor")]
    public void RecoveryCopiesCannotBypassPrimaryPinsUsingWindowsPathAliases(string recoveryName)
    {
        using var fixture = new FixtureDirectory();
        var pins = PackagePins(fixture);
        pins["rules/builtin.pack.xor"] = Digest(fixture.Write("rules/builtin.pack.xor", "inert primary"));
        pins[recoveryName] = Digest(fixture.Write(".recovery/rules/builtin.pack.xor", "different inert recovery"));
        fixture.Write("integrity.json", JsonSerializer.Serialize(pins));
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
    }

    [Theory]
    [InlineData("VigorScanner.exe")]
    [InlineData("vigorscanner.EXE")]
    public void DuplicateJsonPinsCannotSilentlyReplaceEarlierPins(string duplicateName)
    {
        using var fixture = new FixtureDirectory();
        var pins = PackagePins(fixture);
        var json = JsonSerializer.Serialize(pins);
        fixture.Write("integrity.json", json[..^1] + "," + JsonSerializer.Serialize(duplicateName)
            + ":" + JsonSerializer.Serialize(pins["VigorScanner.exe"]) + "}");
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{malformed}")]
    [InlineData("{\"VigorScanner.exe\":null}")]
    [InlineData("{\"VigorScanner.exe\":42}")]
    public void MalformedManifestsFailWithAReportedDataError(string json)
    {
        using var fixture = new FixtureDirectory();
        fixture.Write("integrity.json", json);
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
    }

    [Fact]
    public void CanonicalPinsSupportWindowsCaseAndUtf8BomWithoutChangingPackageBytes()
    {
        using var fixture = new FixtureDirectory();
        var pins = PackagePins(fixture);
        pins["rules/builtin.pack.xor"] = Digest(fixture.Write("rules/builtin.pack.xor", "inert resource"));
        pins[".RECOVERY/RULES/builtin.pack.xor"] = Digest(fixture.Write(".recovery/rules/builtin.pack.xor", "inert resource"));
        var json = JsonSerializer.Serialize(pins.ToDictionary(pair => pair.Key.ToUpperInvariant(), pair => pair.Value));
        var path = Path.Combine(fixture.Path, "integrity.json");
        File.WriteAllText(path, json, new System.Text.UTF8Encoding(true));
        var saved = File.ReadAllBytes(path);
        var verified = IntegrityVerifier.Verify(fixture.Path);
        Assert.True(verified.Anchored);
        Assert.Equal(4, verified.Hashes.Count);
        Assert.Equal(saved, File.ReadAllBytes(path));
    }

    [Fact]
    public void OversizedManifestIsRejectedBeforeParsing()
    {
        using var fixture = new FixtureDirectory();
        fixture.Write("integrity.json", new string(' ', 512 * 1024 + 1));
        var error = Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        Assert.Contains("size limit", error.Message);
    }

    [Fact]
    public void NestedEngineAndPinnedRecoveryCopiesAreVerifiedAndUnlistedEngineFilesAreRejected()
    {
        using var fixture = new FixtureDirectory();
        var names = new[] { "VigorScanner.exe", "engine/vigor_scanner.exe", "rules/builtin.pack.xor", ".recovery/rules/builtin.pack.xor" };
        var pins = names.ToDictionary(name => name, name => Digest(fixture.Write(name, "inert package placeholder")));
        File.WriteAllText(Path.Combine(fixture.Path, "integrity.json"), JsonSerializer.Serialize(pins));
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        var unexpected = fixture.Write("engine/unlisted.dll", "inert additional module");
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        File.Delete(unexpected);
        var backup = Path.Combine(fixture.Path, ".recovery/rules/builtin.pack.xor");
        File.WriteAllText(backup, "inert modified recovery");
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        // Updating a backup's own pin cannot bless a copy that differs from its
        // primary rule database, even if all manifest hashes match their files.
        pins[".recovery/rules/builtin.pack.xor"] = Digest(backup);
        File.WriteAllText(Path.Combine(fixture.Path, "integrity.json"), JsonSerializer.Serialize(pins));
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
    }

    private static string Digest(string path)
    {
        using var input = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(input));
    }

    private static Dictionary<string, string> PackagePins(FixtureDirectory fixture) =>
        new[] { "VigorScanner.exe", "engine/vigor_scanner.exe" }
            .ToDictionary(name => name, name => Digest(fixture.Write(name, "inert package placeholder")));
}
