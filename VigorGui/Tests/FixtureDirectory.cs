using System.IO;

namespace VigorGui.Tests;

internal sealed class FixtureDirectory : IDisposable
{
    public static string Workspace
    {
        get
        {
            for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
                if (File.Exists(System.IO.Path.Combine(directory.FullName, "MISSION.md"))) return directory.FullName;
            throw new InvalidOperationException("Tests must run inside the Vigor workspace.");
        }
    }
    public string Path { get; } = System.IO.Path.Combine(Workspace, "target", "test-fixtures", "dotnet-" + Guid.NewGuid().ToString("N"));
    public FixtureDirectory() => Directory.CreateDirectory(Path);
    public string Write(string name, string content)
    {
        var path = System.IO.Path.GetFullPath(System.IO.Path.Combine(Path, name));
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }
    public void Dispose()
    {
        // Live executable tests stage binaries under this workspace. Windows
        // security scanners can briefly retain a read handle after the child
        // process has exited, so fixture cleanup must be retry-safe and must
        // never turn a completed test into a cleanup failure.
        for (var attempt = 0; attempt < 8; attempt++)
        {
            try
            {
                if (!Directory.Exists(Path)) return;
                Directory.Delete(Path, true);
                return;
            }
            catch (UnauthorizedAccessException) when (attempt < 7)
            {
                NormalizeAttributes();
                Thread.Sleep(100 * (attempt + 1));
            }
            catch (IOException) when (attempt < 7)
            {
                Thread.Sleep(100 * (attempt + 1));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                return;
            }
        }
        // A host scanner may still own a transient handle. The directory is
        // workspace-local and can be cleaned by the next test run; its lock
        // must not mask the test result.

        void NormalizeAttributes()
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(Path, "*", SearchOption.AllDirectories))
                    File.SetAttributes(file, FileAttributes.Normal);
                foreach (var directory in Directory.EnumerateDirectories(Path, "*", SearchOption.AllDirectories))
                    File.SetAttributes(directory, FileAttributes.Normal);
                File.SetAttributes(Path, FileAttributes.Normal);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }
}
