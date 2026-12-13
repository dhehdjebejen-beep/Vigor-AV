using System.Diagnostics;
using System.IO;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class TargetSelectionTests(ITestOutputHelper output)
{
    [Fact]
    public void DirectoryCoverageUsesWholeAncestorsAndAcceptsVerbatimUnicodePaths()
    {
        using var fixture = new FixtureDirectory();
        var child = fixture.Write("папка/nested/input.txt", "ordinary text");
        var parent = Path.GetDirectoryName(Path.GetDirectoryName(child)!)!;
        var sibling = fixture.Write("папка-other/input.txt", "ordinary text");
        var other = fixture.Write("independent.txt", "ordinary text");
        var selected = EngineClient.NormalizeTargets([child, parent + Path.DirectorySeparatorChar,
            @"\\?\" + parent.ToUpperInvariant(), sibling, other, other]);
        Assert.Equal(3, selected.Count);
        Assert.Contains(sibling, selected);
        Assert.Contains(other, selected);
        Assert.Single(selected.Where(Directory.Exists));
        Assert.DoesNotContain(child, selected);
        var root = Path.GetPathRoot(fixture.Path)!;
        Assert.Equal([root], EngineClient.NormalizeTargets([child, sibling, root]));

        // A missing descendant needs its own discovery issue, even when the
        // parent will be scanned. Existing descendants are still deduplicated.
        var missing = Path.Combine(parent, "missing.txt");
        Assert.Equal([parent, missing], EngineClient.NormalizeTargets([child, missing, parent, missing]));
        Assert.Empty(EngineClient.NormalizeTargets([]));
    }

    [Fact]
    public void ManySiblingFilesRetainStableOrderWithoutRepeatedFilesystemProbes()
    {
        using var fixture = new FixtureDirectory();
        var paths = Enumerable.Range(0, 512).Select(index => fixture.Write($"files/item-{index:D4}.txt", "inert")).Reverse().ToArray();
        _ = EngineClient.NormalizeTargets(paths.Take(2));
        var clock = Stopwatch.StartNew();
        var selected = EngineClient.NormalizeTargets(paths);
        var ancestorMs = clock.Elapsed.TotalMilliseconds;
        Assert.Equal(paths, selected);

        // Preserve the previous whole-component behavior as a profiling
        // reference, including its repeated directory probes. No timing gate.
        clock.Restart();
        var reference = new List<string>();
        foreach (var target in paths)
            if (!reference.Any(root => Directory.Exists(root) && target.StartsWith(
                root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                reference.Add(target);
        clock.Stop();
        Assert.Equal(reference, selected);
        output.WriteLine($"512 sibling files: ancestor lookup {ancestorMs:F3} ms; previous repeated directory probes {clock.Elapsed.TotalMilliseconds:F3} ms.");

        var parent = Path.GetDirectoryName(paths[0])!;
        Assert.Equal([parent], EngineClient.NormalizeTargets(paths.Append(parent)));
        Assert.All(paths, path => Assert.Equal("inert", File.ReadAllText(path)));
    }
}
