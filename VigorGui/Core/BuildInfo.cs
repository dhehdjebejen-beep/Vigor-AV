using System.Reflection;

namespace VigorGui.Core;

public static class BuildInfo
{
    public static int Number { get; } = int.Parse(
        typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyFileVersionAttribute>()!.Version.Split('.')[3],
        System.Globalization.CultureInfo.InvariantCulture);
    public static string Version => $"0.1.0+build.{Number}";
}
