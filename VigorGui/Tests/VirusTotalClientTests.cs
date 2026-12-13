using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

using VirusTotalClient = VigorGui.Core.VirusTotalClient;

public sealed class VirusTotalClientTests
{
    private static readonly string Hash = new('a', 64);
    private static readonly string Key = new('0', 64); // inert synthetic credential; never a live key
    private static string Body(string? hash = null, string stats = "\"malicious\":2,\"suspicious\":1,\"harmless\":4,\"undetected\":50") =>
        "{\"data\":{\"type\":\"file\",\"id\":\"" + (hash ?? Hash) + "\",\"attributes\":{\"sha256\":\"" + (hash ?? Hash)
        + "\",\"last_analysis_date\":1700000000,\"last_analysis_stats\":{" + stats + "}}}}";

    [Fact]
    public async Task LookupSendsOnlyNormalizedHashAndPerRequestKeyAndReturnsBoundStatistics()
    {
        var calls = 0;
        using var client = new VirusTotalClient(new Handler(async (request, token) =>
        {
            calls++;
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("https://www.virustotal.com/api/v3/files/" + Hash, request.RequestUri!.AbsoluteUri);
            Assert.Null(request.Content);
            Assert.Equal(Key, Assert.Single(request.Headers.GetValues("x-apikey")));
            Assert.Equal("application/json", Assert.Single(request.Headers.Accept).MediaType);
            await Task.CompletedTask;
            return new(HttpStatusCode.OK) { Content = new StringContent(Body()) };
        }));
        var result = await client.LookupAsync(Hash.ToUpperInvariant(), Key);
        Assert.Equal(VirusTotalStatus.Found, result.Status);
        Assert.Equal(Hash, result.Sha256);
        Assert.Equal(new VirusTotalStatistics(2, 1, 4, 50, 0, 0, 0, 0), result.Statistics);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), result.LastAnalysis);
        Assert.Equal(1, calls);
    }

    [Theory]
    [InlineData(404, VirusTotalStatus.NotFound)]
    [InlineData(401, VirusTotalStatus.Unauthorized)]
    [InlineData(403, VirusTotalStatus.Unauthorized)]
    [InlineData(429, VirusTotalStatus.RateLimited)]
    [InlineData(302, VirusTotalStatus.Unavailable)]
    [InlineData(500, VirusTotalStatus.Unavailable)]
    [InlineData(503, VirusTotalStatus.Unavailable)]
    public async Task HttpFailuresAreDistinctNeverCleanAndNeverRetried(int code, VirusTotalStatus expected)
    {
        var calls = 0;
        using var client = new VirusTotalClient(new Handler((_, _) =>
        {
            calls++;
            // Error bodies may contain sensitive server text; never surface it.
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)code) { Content = new StringContent(Key) });
        }));
        var result = await client.LookupAsync(Hash, Key);
        Assert.Equal(expected, result.Status); Assert.Null(result.Statistics); Assert.Equal(1, calls);
        Assert.DoesNotContain(Key, result.ToString());
    }

    [Fact]
    public async Task InvalidDigestsKeysAndCancelledRequestsMakeNoHttpCall()
    {
        using var client = new VirusTotalClient(new Handler((_, _) => throw new Xunit.Sdk.XunitException("Unexpected HTTP request")));
        foreach (var invalid in new[] { "", "abc", new string('z', 64), Hash + "/other", Hash + "\r\n" })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.LookupAsync(invalid, Key));
            if (invalid.Length > 0) await Assert.ThrowsAsync<ArgumentException>(() => client.LookupAsync(Hash, invalid));
        }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LookupAsync(Hash, Key, new CancellationToken(true)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public async Task MissingKeyReturnsExplicitFallbackWithoutNetwork(string? key)
    {
        using var client = new VirusTotalClient(new Handler((_, _) => throw new Xunit.Sdk.XunitException("Unexpected HTTP request")));
        var result = await client.LookupAsync(Hash.ToUpperInvariant(), key);
        Assert.Equal(VirusTotalStatus.NoApiKey, result.Status);
        Assert.Equal(Hash, result.Sha256);
        Assert.Null(result.Statistics);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LookupAsync(Hash, key, new CancellationToken(true)));
    }

    [Fact]
    public async Task MalformedMismatchedNegativeAndOversizedResponsesAreRejected()
    {
        var valid = Body();
        foreach (var body in new[] { "{", "{}", Body(new string('b', 64)), valid.Replace("\"file\"", "\"url\""),
            Body(stats: "\"malicious\":-1,\"suspicious\":0,\"harmless\":0,\"undetected\":0"),
            Body(stats: "\"malicious\":2147483648,\"suspicious\":0,\"harmless\":0,\"undetected\":0"),
            Body(stats: "\"malicious\":\"2\""), valid.Replace("1700000000", "-1"), new string(' ', VirusTotalClient.ResponseLimit + 1) })
        {
            using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(body) })));
            var error = await Assert.ThrowsAsync<InvalidDataException>(() => client.LookupAsync(Hash, Key));
            Assert.DoesNotContain(Key, error.ToString());
        }
        using var unbounded = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(new NonSeekableStream(new byte[VirusTotalClient.ResponseLimit + 1])) })));
        await Assert.ThrowsAsync<InvalidDataException>(() => unbounded.LookupAsync(Hash, Key));
    }

    [Fact]
    public async Task TransportFailureTimeoutAndCallerCancellationRemainDistinct()
    {
        using var offline = new VirusTotalClient(new Handler((_, _) => throw new HttpRequestException("synthetic offline")));
        Assert.Equal(VirusTotalStatus.Unavailable, (await offline.LookupAsync(Hash, Key)).Status);
        using var timeout = new VirusTotalClient(new Handler((_, _) => throw new TaskCanceledException()));
        Assert.Equal(VirusTotalStatus.TimedOut, (await timeout.LookupAsync(Hash, Key)).Status);
        using var cancellation = new CancellationTokenSource();
        using var waiting = new VirusTotalClient(new Handler(async (_, token) =>
        {
            cancellation.Cancel();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException();
        }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.LookupAsync(Hash, Key, cancellation.Token));
    }

    [Fact]
    public async Task CancellationDuringBodyStreamingPropagatesAndDisposesTheResponse()
    {
        using var cancellation = new CancellationTokenSource();
        var stream = new BlockingStream(cancellation);
        using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(stream) })));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LookupAsync(Hash, Key, cancellation.Token));
        Assert.True(stream.Disposed);
    }

    [Fact]
    public async Task CancellationAtEndOfBodyCannotPublishStatistics()
    {
        using var cancellation = new CancellationTokenSource();
        var stream = new CancelAtEndStream(Encoding.UTF8.GetBytes(Body()), cancellation);
        using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(stream) })));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LookupAsync(Hash, Key, cancellation.Token));
        Assert.True(stream.Disposed);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeadlineCancelsStalledHeadersAndBodyWithoutRetrying(bool body)
    {
        var calls = 0;
        var stream = new DeadlineStream();
        CancellationToken observed = default;
        using var client = new VirusTotalClient(new Handler(async (_, token) =>
        {
            calls++;
            observed = token;
            if (!body) await Task.Delay(Timeout.Infinite, token);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(stream) };
        }), TimeSpan.FromMilliseconds(100));
        using (stream)
        {
            var result = await client.LookupAsync(Hash, Key).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(VirusTotalStatus.TimedOut, result.Status);
            Assert.Null(result.Statistics);
            Assert.Null(result.LastAnalysis);
            // HttpClient releases its header-phase linked token once headers
            // arrive. Streaming receives the request deadline directly.
            Assert.True((body ? stream.Token : observed).IsCancellationRequested);
            Assert.Equal(1, calls);
            if (body)
            {
                Assert.True(stream.Started);
                Assert.True(stream.Disposed);
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task BodyTransportFailureNeverReturnsPartialStatisticsAndDisposesTheResponse(int prefix)
    {
        var body = Encoding.UTF8.GetBytes(Body());
        var stream = new InterruptedStream(body[..(prefix * body.Length / 2)]);
        var calls = 0;
        using var client = new VirusTotalClient(new Handler((_, _) =>
        {
            calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(stream) });
        }));

        var result = await client.LookupAsync(Hash, Key);

        Assert.Equal(VirusTotalStatus.Unavailable, result.Status);
        Assert.Equal(Hash, result.Sha256);
        Assert.Null(result.Statistics);
        Assert.Null(result.LastAnalysis);
        Assert.DoesNotContain(Key, result.ToString());
        Assert.Equal(1, calls);
        Assert.True(stream.Disposed);
    }

    [Fact]
    public async Task CallerCancellationWinsOverBodyTransportFailureAndDisposesTheResponse()
    {
        using var cancellation = new CancellationTokenSource();
        var stream = new FailingCancellationStream(cancellation);
        using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(stream) })));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LookupAsync(Hash, Key, cancellation.Token));
        Assert.True(stream.Disposed);
    }

    [Fact]
    public async Task DeadlineWinsOverBodyTransportFailureWithoutReturningPartialStatistics()
    {
        var stream = new FailingCancellationStream(null);
        using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(stream) })), TimeSpan.FromMilliseconds(100));

        var result = await client.LookupAsync(Hash, Key).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(VirusTotalStatus.TimedOut, result.Status);
        Assert.Null(result.Statistics);
        Assert.Null(result.LastAnalysis);
        Assert.True(stream.Disposed);
    }

    [Fact]
    public async Task ResponseExactlyAtLimitStillParsesAndKeysNeverCarryBetweenRequests()
    {
        var nextKey = new string('1', 64);
        var calls = 0;
        using var client = new VirusTotalClient(new Handler((request, _) =>
        {
            Assert.Equal(++calls == 1 ? Key : nextKey, Assert.Single(request.Headers.GetValues("x-apikey")));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(Body().PadRight(VirusTotalClient.ResponseLimit)) });
        }));
        Assert.Equal(VirusTotalStatus.Found, (await client.LookupAsync(Hash, Key)).Status);
        Assert.Equal(VirusTotalStatus.Found, (await client.LookupAsync(Hash, nextKey)).Status);
        Assert.Equal(2, calls);
    }

    [Theory]
    [InlineData("\"data\":", "\"data\":{},\"data\":")]
    [InlineData("\"id\":", "\"id\":\"different-file\",\"id\":")]
    [InlineData("\"sha256\":", "\"sha256\":\"different-file\",\"sha256\":")]
    [InlineData("\"malicious\":2", "\"malicious\":0,\"malicious\":2")]
    [InlineData("\"malicious\":2", "\"malicious\":2,\"malicious\":0")]
    [InlineData("\"malicious\":2", "\"malicious\":0,\"mali\\u0063ious\":2")]
    public async Task DuplicateIdentityAndStatisticsAreRejectedAndResponseIsDisposed(string original, string replacement)
    {
        var stream = new InterruptedStream(Encoding.UTF8.GetBytes(Body().Replace(original, replacement))) { FailAtEnd = false };
        using var client = new VirusTotalClient(new Handler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(stream) })));
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => client.LookupAsync(Hash, Key));
        Assert.DoesNotContain(Key, error.ToString());
        Assert.True(stream.Disposed);
    }

    [Fact]
    public async Task ConcurrentLookupsKeepEachHashAndKeyBoundToItsOwnResponse()
    {
        var otherHash = new string('b', 64);
        var otherKey = new string('1', 64);
        var arrived = 0;
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var client = new VirusTotalClient(new Handler(async (request, token) =>
        {
            var hash = request.RequestUri!.Segments.Last();
            Assert.Equal(hash == Hash ? Key : otherKey, Assert.Single(request.Headers.GetValues("x-apikey")));
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Null(request.Content);
            if (Interlocked.Increment(ref arrived) == 2) ready.SetResult();
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
            return new(HttpStatusCode.OK) { Content = new StringContent(Body(hash)) };
        }));
        var results = await Task.WhenAll(client.LookupAsync(Hash, Key), client.LookupAsync(otherHash, otherKey));
        Assert.Equal(new[] { Hash, otherHash }, results.Select(result => result.Sha256));
        Assert.All(results, result => Assert.Equal(VirusTotalStatus.Found, result.Status));
        Assert.Equal(VirusTotalStatus.NoApiKey, (await client.LookupAsync(Hash, null)).Status);
        Assert.Equal(2, arrived);
    }

    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
    private sealed class NonSeekableStream(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }
    private sealed class InterruptedStream(byte[] prefix) : MemoryStream(prefix)
    {
        public bool Disposed { get; private set; }
        public bool FailAtEnd { get; init; } = true;
        public override bool CanSeek => false;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (FailAtEnd && Position == Length) throw new IOException(Key);
            return base.ReadAsync(buffer, cancellationToken);
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
    private sealed class BlockingStream(CancellationTokenSource cancellation) : MemoryStream
    {
        public bool Disposed { get; private set; }
        public override bool CanSeek => false;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellation.Cancel();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
    private sealed class FailingCancellationStream(CancellationTokenSource? caller) : MemoryStream
    {
        public bool Disposed { get; private set; }
        public override bool CanSeek => false;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            caller?.Cancel();
            try { await Task.Delay(Timeout.Infinite, cancellationToken); }
            catch (OperationCanceledException) { throw new IOException("synthetic connection closed during cancellation"); }
            return 0;
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
    private sealed class CancelAtEndStream(byte[] bytes, CancellationTokenSource cancellation) : MemoryStream(bytes)
    {
        public bool Disposed { get; private set; }
        public override bool CanSeek => false;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position != Length) return base.ReadAsync(buffer, cancellationToken);
            cancellation.Cancel();
            return ValueTask.FromResult(0);
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
    private sealed class DeadlineStream : MemoryStream
    {
        public bool Started { get; private set; }
        public bool Disposed { get; private set; }
        public CancellationToken Token { get; private set; }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Started = true;
            Token = cancellationToken;
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
}
