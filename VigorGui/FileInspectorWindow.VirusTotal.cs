using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using VigorGui.Core;

namespace VigorGui;

public partial class FileInspectorWindow
{
    private readonly Func<string> virusTotalApiKey;
    private CancellationTokenSource? virusTotalRequest;
    private string? virusTotalState;
    private VirusTotalResult? virusTotalResult;
    internal Func<string, string, CancellationToken, Task<VirusTotalResult>> VirusTotalQuery { get; set; } = VirusTotalClient.QueryAsync;
    internal Action<Uri> OpenBrowser { get; set; } = uri => Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });

    private void ResetVirusTotal()
    {
        var previous = virusTotalRequest;
        virusTotalRequest = null;
        previous?.Cancel();
        virusTotalState = null;
        virusTotalResult = null;
        RefreshVirusTotal();
    }

    internal void RefreshVirusTotal()
    {
        VirusTotalStatus.Text = virusTotalResult is { } result
            ? UiText.Current.Format("VirusTotalRatio", result.Detections, result.Total)
            : virusTotalState is { } state ? UiText.Current[state] : "";
        VirusTotalButton.IsEnabled = !closed && ActionPolicy.ValidDigest(file?.Hashes?.Sha256);
        VirusTotalLinkButton.IsEnabled = !closed && virusTotalRequest is null && ActionPolicy.ValidDigest(file?.Hashes?.Sha256);
        VirusTotalLinkButton.Visibility = virusTotalApiKey().Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OpenVirusTotal(object sender, RoutedEventArgs e)
    {
        if (closed || VirusTotalClient.FileUri(file?.Hashes?.Sha256) is not { } uri) return;
        try { OpenBrowser(uri); }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException)
        { virusTotalState = "VirusTotalBrowserFailed"; virusTotalResult = null; RefreshVirusTotal(); }
    }

    private async void LookupVirusTotal(object sender, RoutedEventArgs e)
    {
        if (closed || virusTotalRequest is not null || !ActionPolicy.ValidDigest(file?.Hashes?.Sha256)) return;
        var snapshot = file!;
        var key = virusTotalApiKey();
        if (key.Length == 0) { OpenVirusTotal(sender, e); return; }
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        virusTotalRequest = cancellation;
        virusTotalState = "VirusTotalLoading";
        virusTotalResult = null;
        RefreshVirusTotal();
        try
        {
            var result = await VirusTotalQuery(snapshot.Hashes!.Sha256, key, cancellation.Token);
            if (closed || cancellation.IsCancellationRequested || !ReferenceEquals(file, snapshot)
                || !ReferenceEquals(virusTotalRequest, cancellation)) return;
            virusTotalResult = result;
            virusTotalState = null;
        }
        catch (VirusTotalException error) { if (ReferenceEquals(virusTotalRequest, cancellation)) virusTotalState = error.StateKey; }
        catch (OperationCanceledException) { if (ReferenceEquals(virusTotalRequest, cancellation)) virusTotalState = "VirusTotalFailed"; }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or ArgumentException
            or InvalidOperationException or OverflowException or KeyNotFoundException or FormatException)
        { if (ReferenceEquals(virusTotalRequest, cancellation)) virusTotalState = "VirusTotalFailed"; }
        finally
        {
            if (ReferenceEquals(virusTotalRequest, cancellation)) virusTotalRequest = null;
            if (!closed) RefreshVirusTotal();
        }
    }
}

internal sealed record VirusTotalResult(int Detections, int Total);
internal sealed class VirusTotalException(string stateKey) : Exception(stateKey)
{
    internal string StateKey { get; } = stateKey;
}

internal static class VirusTotalClient
{
    private static readonly HttpClient Client = new(new HttpClientHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(10) };

    internal static Uri? FileUri(string? digest) => ActionPolicy.ValidDigest(digest)
        ? new("https://www.virustotal.com/gui/file/" + digest!.ToLowerInvariant()) : null;

    internal static Task<VirusTotalResult> QueryAsync(string digest, string key, CancellationToken token) => QueryAsync(Client, digest, key, token);

    internal static async Task<VirusTotalResult> QueryAsync(HttpClient client, string digest, string key, CancellationToken token)
    {
        if (!ActionPolicy.ValidDigest(digest)) throw new ArgumentException("Invalid SHA-256.");
        if (!VirusTotalKeyStore.ValidKey(key) || key.Length == 0) throw new ArgumentException("Invalid API key.");
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + digest.ToLowerInvariant());
        request.Headers.Add("x-apikey", key);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) throw new VirusTotalException(response.StatusCode switch {
            HttpStatusCode.NotFound => "VirusTotalNotFound", HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "VirusTotalKeyRejected",
            HttpStatusCode.TooManyRequests => "VirusTotalRateLimited", _ => "VirusTotalFailed"
        });
        // Bound streamed responses even when Content-Length is omitted.
        using var body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        using var bounded = new MemoryStream();
        var buffer = new byte[4096];
        int read;
        while ((read = await body.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
        {
            if (bounded.Length + read > 64 * 1024) throw new InvalidDataException("Response exceeds display limit.");
            bounded.Write(buffer, 0, read);
        }
        using var json = JsonDocument.Parse(bounded.ToArray());
        var stats = json.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
        var total = 0;
        var detections = 0;
        foreach (var item in stats.EnumerateObject())
        {
            var count = item.Value.GetInt32();
            if (count is < 0 or > 10_000) throw new InvalidDataException("Invalid engine count.");
            total = checked(total + count);
            if (item.Name is "malicious" or "suspicious") detections = checked(detections + count);
        }
        return new(detections, total);
    }
}
