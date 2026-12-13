using Xunit;

namespace VigorGui.Tests;

public sealed class NativeHardeningTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void MissingLibraryStillAttemptsEveryIndependentProtection(int missingCall)
    {
        var calls = new List<int>();
        bool Apply(int policy)
        {
            calls.Add(policy);
            if (calls.Count - 1 == missingCall) throw new System.DllNotFoundException();
            return true;
        }
        Assert.Equal("partial", NativeHardening.Apply(_ => Apply(-1), (policy, _) => Apply(policy)));
        Assert.Equal(new[] { -1, 3, 6, 10 }, calls);
    }

    [Fact]
    public void UnexpectedProgrammingErrorsAreNotReportedAsAnUnavailableProtection()
    {
        Assert.Throws<InvalidOperationException>(() => NativeHardening.Apply(_ => throw new InvalidOperationException(), (_, _) => true));
        Assert.Throws<InvalidOperationException>(() => NativeHardening.Apply(_ => true, (_, _) => throw new InvalidOperationException()));
    }

    [Fact]
    public void EveryUnavailableProtectionIsAttemptedAndTheStatusStaysPartial()
    {
        var calls = new List<int>();
        var state = NativeHardening.Apply(_ => { calls.Add(-1); throw new EntryPointNotFoundException(); },
            (policy, _) => { calls.Add(policy); if (policy == 6) throw new EntryPointNotFoundException(); return false; });
        Assert.Equal("partial", state);
        Assert.Equal(new[] { -1, 3, 6, 10 }, calls);
    }

    [Fact]
    public void NativeImportsResolveOnlyFromSystem32AndPreserveWindowsErrors()
    {
        var imports = typeof(NativeHardening).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
            .Where(method => method.IsDefined(typeof(System.Runtime.InteropServices.DllImportAttribute), false)).ToList();
        Assert.Equal(2, imports.Count);
        foreach (var method in imports)
        {
            var import = Assert.Single(method.GetCustomAttributes(typeof(System.Runtime.InteropServices.DllImportAttribute), false)
                .Cast<System.Runtime.InteropServices.DllImportAttribute>());
            Assert.Equal("kernel32.dll", import.Value);
            Assert.True(import.ExactSpelling);
            Assert.True(import.SetLastError);
            var search = Assert.Single(method.GetCustomAttributes(typeof(System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute), false)
                .Cast<System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute>());
            Assert.Equal(System.Runtime.InteropServices.DllImportSearchPath.System32, search.Paths);
        }
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(3, true)]
    public void UnavailablePolicyDoesNotSuppressRemainingProtections(int failedCall, bool missingApi)
    {
        var calls = new List<(int Policy, uint Flags)>();
        bool Apply(int policy, uint flags)
        {
            calls.Add((policy, flags));
            if (calls.Count - 1 != failedCall) return true;
            if (missingApi) throw new EntryPointNotFoundException();
            return false;
        }
        var state = NativeHardening.Apply(flags => Apply(-1, flags), Apply);
        Assert.Equal(failedCall < 0 ? "enabled" : "partial", state);
        Assert.Equal(new[] { (-1, 0x800u), (3, 3u), (6, 1u), (10, 7u) }, calls);
    }
}
