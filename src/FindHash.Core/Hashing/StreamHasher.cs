using System.Buffers;
using System.Diagnostics;

namespace FindHash.Core.Hashing;

/// <summary>Progress of a streaming hash computation.</summary>
public readonly record struct HashProgress(long BytesProcessed, long? TotalBytes, TimeSpan Elapsed)
{
    /// <summary>0..1, or null when the total length is unknown.</summary>
    public double? Fraction => TotalBytes is > 0 ? Math.Clamp((double)BytesProcessed / TotalBytes.Value, 0, 1) : null;

    public double BytesPerSecond => Elapsed.TotalSeconds > 0 ? BytesProcessed / Elapsed.TotalSeconds : 0;
}

/// <summary>A digest produced by one algorithm.</summary>
public sealed record DigestResult(HashAlgorithmDescriptor Algorithm, byte[] Digest)
{
    public string Hex => Convert.ToHexStringLower(Digest);

    public string Format(DigestFormat format) => DigestText.Format(Digest, format);
}

/// <summary>Every requested digest of one stream, plus how long it took.</summary>
public sealed record StreamHashResult(long Length, TimeSpan Elapsed, IReadOnlyList<DigestResult> Digests)
{
    public double BytesPerSecond => Elapsed.TotalSeconds > 0 ? Length / Elapsed.TotalSeconds : 0;

    public DigestResult? Get(HashAlgorithmId id) => Digests.FirstOrDefault(d => d.Algorithm.Id == id);
}

/// <summary>
/// Hashes streams and files with any number of algorithms in a single pass. Reads are pipelined
/// with hashing (the next chunk is read while the current one is hashed) and, when several
/// algorithms are requested, each chunk is hashed by all of them in parallel.
/// </summary>
public static class StreamHasher
{
    internal const int ChunkSize = 1 << 20;
    private const int ParallelThreshold = 64 * 1024;
    private static readonly TimeSpan s_reportInterval = TimeSpan.FromMilliseconds(80);

    public static async Task<StreamHashResult> HashAsync(
        Stream stream,
        IEnumerable<HashAlgorithmId> algorithms,
        IProgress<HashProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(algorithms);

        var ids = algorithms.Distinct().ToArray();
        if (ids.Length == 0)
        {
            throw new ArgumentException("Select at least one algorithm.", nameof(algorithms));
        }

        long? total = stream.CanSeek ? stream.Length - stream.Position : null;
        var hashers = new IIncrementalHasher[ids.Length];
        var current = ArrayPool<byte>.Shared.Rent(ChunkSize);
        var next = ArrayPool<byte>.Shared.Rent(ChunkSize);
        Task<int>? pendingRead = null;
        try
        {
            for (var i = 0; i < ids.Length; i++)
            {
                hashers[i] = Hasher.CreateIncremental(ids[i]);
            }

            var stopwatch = Stopwatch.StartNew();
            var lastReport = -s_reportInterval; // report the first chunk immediately
            long processed = 0;

            var read = await stream.ReadAsync(current.AsMemory(0, ChunkSize), cancellationToken).ConfigureAwait(false);
            while (read > 0)
            {
                pendingRead = stream.ReadAsync(next.AsMemory(0, ChunkSize), cancellationToken).AsTask();
                HashChunk(hashers, new ArraySegment<byte>(current, 0, read));
                processed += read;

                if (progress is not null && stopwatch.Elapsed - lastReport >= s_reportInterval)
                {
                    lastReport = stopwatch.Elapsed;
                    progress.Report(new HashProgress(processed, total, lastReport));
                }

                read = await pendingRead.ConfigureAwait(false);
                pendingRead = null;
                (current, next) = (next, current);
            }

            var digests = new DigestResult[ids.Length];
            for (var i = 0; i < ids.Length; i++)
            {
                digests[i] = new DigestResult(hashers[i].Algorithm, hashers[i].GetHashAndReset());
            }

            stopwatch.Stop();
            progress?.Report(new HashProgress(processed, total ?? processed, stopwatch.Elapsed));
            return new StreamHashResult(processed, stopwatch.Elapsed, digests);
        }
        finally
        {
            // A read may still be filling a pooled buffer if hashing threw; let it land first.
            if (pendingRead is not null)
            {
                try
                {
                    await pendingRead.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // The exception that brought us here is the one worth surfacing.
                }
            }

            foreach (var hasher in hashers)
            {
                hasher?.Dispose();
            }

            ArrayPool<byte>.Shared.Return(current);
            ArrayPool<byte>.Shared.Return(next);
        }
    }

    public static async Task<StreamHashResult> HashFileAsync(
        string path,
        IEnumerable<HashAlgorithmId> algorithms,
        IProgress<HashProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var options = new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 0,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        };

        var stream = new FileStream(path, options);
        await using (stream.ConfigureAwait(false))
        {
            return await HashAsync(stream, algorithms, progress, cancellationToken).ConfigureAwait(false);
        }
    }

    private static void HashChunk(IIncrementalHasher[] hashers, ArraySegment<byte> chunk)
    {
        if (hashers.Length == 1 || chunk.Count < ParallelThreshold)
        {
            foreach (var hasher in hashers)
            {
                hasher.Append(chunk);
            }

            return;
        }

        Parallel.For(0, hashers.Length, i => hashers[i].Append(chunk));
    }
}
