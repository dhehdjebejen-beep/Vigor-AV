using System.Diagnostics;
using System.IO;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Bounded offline context, separate from the local threat score.
/// Only verifier results bound to the scan's exact raw hash may name a publisher.</summary>
internal static class ScanContext
{
    internal static void Enrich(ScanReport report, CancellationToken cancellation)
    {
        if (report.Cancelled || cancellation.IsCancellationRequested)
        {
            ResetContext(report);
            report.Cancelled = true;
            return;
        }
        AutorunInventory autoruns;
        try { autoruns = AutorunInventory.Capture(cancellation); }
        catch (OperationCanceledException) { ResetContext(report); report.Cancelled = true; return; }
        Enrich(report, autoruns, AuthenticodeVerifier.Verify, cancellation);
    }

    internal static void Enrich(ScanReport report, AutorunInventory autoruns,
        Func<string, AuthenticodeResult> verify, CancellationToken cancellation)
    {
        // A new inspection must never inherit positive context from a previous
        // pass when changed coverage, budgets or cancellation prevent checking.
        ResetContext(report);
        if (report.Cancelled || cancellation.IsCancellationRequested) { report.Cancelled = true; return; }
        var clock = Stopwatch.StartNew();
        var checkedFiles = 0;
        long checkedBytes = 0;
        foreach (var file in report.Files.OrderByDescending(file => file.Score))
        {
            if (cancellation.IsCancellationRequested) { report.Cancelled = true; break; }
            file.Autorun = autoruns.ForPath(file.Path);
            if (file.Status.Kind != "scanned" || !ActionPolicy.ValidDigest(file.Hashes?.Sha256)) continue;
            if (AuthenticodeVerifier.CertificateBlocked(file))
            {
                file.Signature = new() { Status = "cscb_blocked", Sha256 = file.Hashes!.Sha256 };
                continue;
            }
            var candidate = file.Intelligence.FormatSummary.Any(property => property.Name == "format" && property.Value == "PE")
                || new[] { ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".msi", ".cat" }.Contains(Path.GetExtension(file.Path), StringComparer.OrdinalIgnoreCase);
            if (!candidate) { file.Signature = new() { Status = "not_applicable" }; continue; }
            if (checkedFiles >= 128 || file.Size > 128L * 1024 * 1024 - checkedBytes || clock.Elapsed > TimeSpan.FromSeconds(3))
            { file.Signature.Reason = "Offline signature verification budget reached."; continue; }
            checkedFiles++;
            checkedBytes += file.Size;
            try
            {
                var signature = verify(file.Path);
                // Windows trust calls cannot be interrupted. Recheck before
                // publishing their result, including the final file in a scan.
                if (cancellation.IsCancellationRequested) { report.Cancelled = true; break; }
                Bind(file, signature);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException
                or System.Security.SecurityException or System.Security.Cryptography.CryptographicException
                or System.ComponentModel.Win32Exception)
            {
                if (cancellation.IsCancellationRequested) { report.Cancelled = true; break; }
                file.Signature = new() { Status = "verification_error", Reason = error.Message };
            }
        }
    }

    private static void ResetContext(ScanReport report)
    {
        foreach (var file in report.Files)
        {
            file.Signature = new();
            file.Autorun = new();
        }
    }

    internal static void Bind(FileResult file, AuthenticodeResult result)
    {
        if (!string.Equals(PathIdentity.Normalize(file.Path), result.Path, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(file.Hashes?.Sha256, result.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            file.Signature = new() { Status = "file_changed", Reason = "Signature verification did not match the scanned file identity." };
            return;
        }
        file.Signature = new()
        {
            Status = result.Status, Sha256 = result.Sha256, SignatureKind = result.SignatureKind, Policy = result.Policy,
            Publisher = result.Status == "valid" ? result.Signer?.Name : null,
            SignerSha256 = result.Status == "valid" ? result.Signer?.Sha256 : null
        };
    }
}
