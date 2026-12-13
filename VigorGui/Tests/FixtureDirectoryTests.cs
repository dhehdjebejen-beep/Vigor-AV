using System.IO;
using Xunit;

namespace VigorGui.Tests;

public sealed class FixtureDirectoryTests
{
    [Fact]
    public async Task CleanupWaitsForOwnedFileHandlesAndRemainsIdempotent()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("ordinary.txt", "ordinary inert fixture");
        var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
        var cleanup = Task.Run(fixture.Dispose);
        bool pending;
        try
        {
            await Task.Delay(150);
            pending = !cleanup.IsCompleted && Directory.Exists(fixture.Path);
        }
        finally { held.Dispose(); }
        await cleanup.WaitAsync(TimeSpan.FromSeconds(6));
        Assert.True(pending, "A locked fixture must not be silently abandoned or reported as deleted.");
        Assert.False(Directory.Exists(fixture.Path));
        fixture.Dispose();
    }
}
