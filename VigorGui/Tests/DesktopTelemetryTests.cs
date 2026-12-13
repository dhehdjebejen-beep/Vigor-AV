using VigorGui;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class DesktopTelemetryTests
{
    [Theory]
    [InlineData(0, "00:00:00.0")]
    [InlineData(99, "00:00:00.0")]
    [InlineData(199, "00:00:00.1")]
    [InlineData(12_999, "00:00:12.9")]
    [InlineData(3_600_000, "01:00:00.0")]
    public void ElapsedDisplayPreservesUsefulTenths(long elapsedMilliseconds, string expected)
    {
        Assert.Equal(expected, MainWindow.FormatElapsed(TimeSpan.FromMilliseconds(elapsedMilliseconds)));
    }

    [Fact]
    public void NegativeElapsedValuesAreClampedToZero()
    {
        Assert.Equal("00:00:00.0", MainWindow.FormatElapsed(TimeSpan.FromMilliseconds(-1)));
    }

    [Fact]
    public void QuickTriageUsesTheBoundedQuickSizeWithoutChangingSavedSettings()
    {
        var settings = new ScannerSettings { MaxFileSizeMiB = 100, EnableAiRules = true,
            AiRulesPath = "reviewed.yar", Exclusions = ["cache"] };

        var quick = MainWindow.PrepareScanSettings(ScanMode.Quick, settings);
        var smart = MainWindow.PrepareScanSettings(ScanMode.Custom, settings);

        Assert.Equal(32, quick.MaxFileSizeMiB);
        Assert.Equal(settings.MaxFileSizeMiB, smart.MaxFileSizeMiB);
        Assert.Equal(100, settings.MaxFileSizeMiB);
        Assert.Equal(settings.Exclusions, quick.Exclusions);
        Assert.NotSame(settings.Exclusions, quick.Exclusions);
        Assert.True(quick.EnableAiRules);
        Assert.Equal("reviewed.yar", quick.AiRulesPath);
    }
}
