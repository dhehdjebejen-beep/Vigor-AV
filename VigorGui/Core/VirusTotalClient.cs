using System.Net;
using System.Text.Json;

namespace VigorGui.Core;

public enum VirusTotalStatus { Found, NotFound, Unauthorized, RateLimited, Unavailable, TimedOut, NoApiKey }
public sealed record VirusTotalStatistics(int Malicious, int Suspicious, int Harmless, int Undetected,
    int Timeout, int ConfirmedTimeout, int Failure, int TypeUnsupported);
public sealed record VirusTotalResult(string Sha256, VirusTotalStatus Status, VirusTotalStatistics? Statistics = null,
    DateTimeOffset? LastAnalysis = null);

/// <summary>Explicit hash lookup only: no upload API, path argument, persisted
/// key, automatic retry, or automatic integration into local threat scores.</summary>
public sealed class VirusTotalClient : IDisposable
{
    internal const int ResponseLimit = 128 * 1024;
    private readonly HttpClient http;
    private readonly TimeSpan requestTimeout;
    public VirusTotalClient() : this(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }) { }
    internal VirusTotalClient(HttpMessageHandler handler, TimeSpan? timeout = null)
    {
        requestTimeout = timeout ?? TimeSpan.FromSeconds(15);
        if (requestTimeout <= TimeSpan.Zero || requestTimeout > TimeSpan.FromSeconds(15))
            throw new ArgumentOutOfRangeException(nameof(timeout));
        // One deadline covers headers and body, including ResponseHeadersRead.
        http = new(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async Task<VirusTotalResult> LookupAsync(string sha256, string? apiKey, CancellationToken cancellationToken = default)
    {
        if (!IsDigest(sha256)) throw new ArgumentException("A SHA-256 digest must contain exactly 64 hexadecimal characters.", nameof(sha256));
        cancellationToken.ThrowIfCancellationRequested();
        sha256 = sha256.ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(apiKey)) return new(sha256, VirusTotalStatus.NoApiKey);
        if (!IsDigest(apiKey)) throw new ArgumentException("A VirusTotal API key must contain exactly 64 hexadecimal characters.", nameof(apiKey));
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + sha256);
        request.Headers.Add("x-apikey", apiKey);
        request.Headers.Accept.ParseAdd("application/json");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(requestTimeout);
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            deadline.Token.ThrowIfCancellationRequested();
            var status = response.StatusCode switch
            {
                HttpStatusCode.OK => VirusTotalStatus.Found,
                HttpStatusCode.NotFound => VirusTotalStatus.NotFound,
                HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => VirusTotalStatus.Unauthorized,
                HttpStatusCode.TooManyRequests => VirusTotalStatus.RateLimited,
                _ => VirusTotalStatus.Unavailable
            };
            if (status != VirusTotalStatus.Found) return new(sha256, status);
            if (response.Content.Headers.ContentLength > ResponseLimit) throw new InvalidDataException("VirusTotal response exceeds its size limit.");
            await using var input = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            while (true)
            {
                var count = await input.ReadAsync(chunk, deadline.Token).ConfigureAwait(false);
                if (count == 0) break;
                if (buffer.Length + count > ResponseLimit) throw new InvalidDataException("VirusTotal response exceeds its size limit.");
                buffer.Write(chunk, 0, count);
            }
            // A stream may complete its final read while cancellation arrives.
            // Never publish statistics from a cancelled or expired request.
            deadline.Token.ThrowIfCancellationRequested();
            return Parse(sha256, buffer.ToArray());
        }
        // ResponseHeadersRead leaves transport failures during body reads to
        // the stream. A cancelled transport may throw an I/O exception instead
        // of OperationCanceledException; caller cancellation takes precedence.
        catch (Exception error) when (error is OperationCanceledException or HttpRequestException or IOException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new(sha256, deadline.IsCancellationRequested || error is OperationCanceledException
                ? VirusTotalStatus.TimedOut : VirusTotalStatus.Unavailable);
        }
    }

    private static VirusTotalResult Parse(string sha256, byte[] bytes)
    {
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            RejectDuplicateProperties(document.RootElement);
            var data = document.RootElement.GetProperty("data");
            if (data.GetProperty("type").GetString() != "file"
                || !string.Equals(data.GetProperty("id").GetString(), sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("VirusTotal returned a different file identity.");
            var attributes = data.GetProperty("attributes");
            if (attributes.TryGetProperty("sha256", out var digest)
                && !string.Equals(digest.GetString(), sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("VirusTotal returned a different file identity.");
            var stats = attributes.GetProperty("last_analysis_stats");
            int Count(string name, bool required = false)
            {
                if (!stats.TryGetProperty(name, out var value) && !required) return 0;
                if (!value.TryGetInt32(out var count) || count < 0) throw new InvalidDataException("Invalid VirusTotal statistics.");
                return count;
            }
            var statistics = new VirusTotalStatistics(Count("malicious", true), Count("suspicious", true),
                Count("harmless", true), Count("undetected", true), Count("timeout"), Count("confirmed-timeout"), Count("failure"), Count("type-unsupported"));
            DateTimeOffset? time = attributes.TryGetProperty("last_analysis_date", out var date)
                ? DateTimeOffset.FromUnixTimeSeconds(date.GetInt64()) : null;
            if (time < DateTimeOffset.UnixEpoch) throw new InvalidDataException("Invalid VirusTotal analysis date.");
            return new(sha256, VirusTotalStatus.Found, statistics, time);
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentOutOfRangeException)
        { throw new InvalidDataException("Invalid VirusTotal response."); }
    }

    // JsonDocument otherwise silently selects the last duplicate property.
    // Reject ambiguous identity/statistics even when one value looks valid.
    private static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidDataException("Ambiguous VirusTotal response.");
                RejectDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) RejectDuplicateProperties(item);
    }

    private static bool IsDigest(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
    public void Dispose() => http.Dispose();
}
