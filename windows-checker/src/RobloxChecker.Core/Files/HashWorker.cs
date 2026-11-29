using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Core.Files;

public enum FileReadStatus { Ok, Missing, AccessDenied, Locked, ChangedDuringHash, Error }

public sealed record FileIdentity(
    string Path, FileReadStatus Status, string? Sha256, long Size, DateTime LastWriteUtc,
    string? FileVersion, string? Product, string? Company, SignatureInfo? Signature, string? Detail);

public sealed record HashJob(string Path, string EventId, HashPurpose Purpose, string EnrichmentType, string Scope)
{
    public DateTimeOffset NotBefore { get; set; }
}

/// <summary>Cache hash/signature terbatas (LRU + TTL), divalidasi ulang dengan ukuran dan waktu tulis file.</summary>
public sealed class FileIdentityCache
{
    private readonly int _max;
    private readonly TimeSpan _ttl;
    private readonly Dictionary<string, LinkedListNode<(string Key, FileIdentity Value, DateTimeOffset Added)>> _map =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<(string Key, FileIdentity Value, DateTimeOffset Added)> _lru = new();
    private readonly Lock _lock = new();

    public FileIdentityCache(int max, TimeSpan ttl)
    {
        _max = max;
        _ttl = ttl;
    }

    public int Count { get { lock (_lock) return _map.Count; } }
    public long Hits { get; private set; }

    public FileIdentity? TryGet(string path, long size, DateTime lastWriteUtc)
    {
        lock (_lock)
        {
            if (!_map.TryGetValue(path, out var node)) return null;
            var (_, value, added) = node.Value;
            if (DateTimeOffset.UtcNow - added > _ttl || value.Size != size || value.LastWriteUtc != lastWriteUtc)
            {
                _lru.Remove(node);
                _map.Remove(path);
                return null;
            }
            _lru.Remove(node);
            _lru.AddFirst(node);
            Hits++;
            return value;
        }
    }

    public void Put(FileIdentity identity)
    {
        if (identity.Status != FileReadStatus.Ok) return;
        lock (_lock)
        {
            if (_map.TryGetValue(identity.Path, out var old))
            {
                _lru.Remove(old);
                _map.Remove(identity.Path);
            }
            while (_map.Count >= _max && _lru.Last is { } last)
            {
                _lru.RemoveLast();
                _map.Remove(last.Value.Key);
            }
            _map[identity.Path] = _lru.AddFirst((identity.Path, identity, DateTimeOffset.UtcNow));
        }
    }

    public void Invalidate(string path)
    {
        lock (_lock)
        {
            if (_map.Remove(path, out var node)) _lru.Remove(node);
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _map.Clear();
            _lru.Clear();
        }
    }
}

/// <summary>
/// Satu worker untuk pekerjaan mahal (hash + verifikasi tanda tangan). Job per path digabung (debounce) sehingga
/// file yang ditulis berulang hanya di-hash setelah tenang. Antrean terbatas; penolakan dihitung.
/// </summary>
public sealed class HashWorker : IDisposable
{
    private const int BufferSize = 128 * 1024;
    private const int MaxAttempts = 3;

    private readonly Dictionary<string, HashJob> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();
    private readonly SemaphoreSlim _signal = new(0);
    private readonly int _capacity;
    private readonly TimeSpan _debounce;
    private readonly FileIdentityCache _cache;
    private readonly ISignatureVerifier _verifier;
    private readonly Action<HashJob, FileIdentity> _onResult;
    private long _rejected;
    private long _completed;

    public HashWorker(int capacity, TimeSpan debounce, FileIdentityCache cache, ISignatureVerifier verifier,
        Action<HashJob, FileIdentity> onResult)
    {
        _capacity = capacity;
        _debounce = debounce;
        _cache = cache;
        _verifier = verifier;
        _onResult = onResult;
    }

    /// <summary>Dicek sebelum tiap job; true = tunda (load shedding).</summary>
    public Func<bool> IsPaused { get; set; } = () => false;
    public int PendingCount { get { lock (_lock) return _pending.Count; } }
    public long Rejected => Interlocked.Read(ref _rejected);
    public long Completed => Interlocked.Read(ref _completed);
    public bool IsIdle { get { lock (_lock) return _pending.Count == 0 && !_busy; } }
    private volatile bool _busy;

    public bool TryEnqueue(HashJob job)
    {
        lock (_lock)
        {
            job.NotBefore = DateTimeOffset.UtcNow + (job.Purpose == HashPurpose.FileChange ? _debounce : TimeSpan.Zero);
            if (_pending.TryGetValue(job.Path, out var existing))
            {
                // Perubahan berulang: tunda lagi, pertahankan EventId pertama agar enrichment merujuk event asal.
                existing.NotBefore = job.NotBefore;
                return true;
            }
            if (_pending.Count >= _capacity)
            {
                Interlocked.Increment(ref _rejected);
                return false;
            }
            _pending[job.Path] = job;
        }
        _cache.Invalidate(job.Path);
        _signal.Release();
        return true;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _signal.WaitAsync(TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }

            while (!ct.IsCancellationRequested && !IsPaused())
            {
                var job = TakeDue();
                if (job is null) break;
                _busy = true;
                try
                {
                    var identity = await ComputeAsync(job.Path, ct).ConfigureAwait(false);
                    Interlocked.Increment(ref _completed);
                    _onResult(job, identity);
                }
                catch (OperationCanceledException) { return; }
                finally { _busy = false; }
            }
        }
    }

    private HashJob? TakeDue()
    {
        lock (_lock)
        {
            HashJob? best = null;
            var now = DateTimeOffset.UtcNow;
            foreach (var job in _pending.Values)
                if (job.NotBefore <= now && (best is null || job.NotBefore < best.NotBefore)) best = job;
            if (best is not null) _pending.Remove(best.Path);
            return best;
        }
    }

    public async Task<FileIdentity> ComputeAsync(string path, CancellationToken ct)
    {
        string? lastDetail = null;
        var lastStatus = FileReadStatus.Error;
        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            FileInfo info;
            try
            {
                info = new FileInfo(path);
                if (!info.Exists) return Missing(path, "file tidak ada (mungkin dihapus/di-rename)");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                return new FileIdentity(path, FileReadStatus.Error, null, 0, default, null, null, null, null, e.Message);
            }

            var size = info.Length;
            var mtime = info.LastWriteTimeUtc;
            var cached = _cache.TryGet(path, size, mtime);
            if (cached is not null) return cached;

            var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
            try
            {
                string sha;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan))
                using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    int read;
                    while ((read = await stream.ReadAsync(buffer.AsMemory(0, BufferSize), ct).ConfigureAwait(false)) > 0)
                        hash.AppendData(buffer, 0, read);
                    sha = Convert.ToHexString(hash.GetHashAndReset());
                }

                info.Refresh();
                if (!info.Exists) return Missing(path, "file hilang saat di-hash");
                if (info.Length != size || info.LastWriteTimeUtc != mtime)
                {
                    lastStatus = FileReadStatus.ChangedDuringHash;
                    lastDetail = $"file berubah selama hashing (percobaan {attempt})";
                    await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                    continue;
                }

                string? version = null, product = null, company = null;
                try
                {
                    var fvi = FileVersionInfo.GetVersionInfo(path);
                    version = fvi.FileVersion;
                    product = fvi.ProductName;
                    company = fvi.CompanyName;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or FileNotFoundException) { }

                var signature = _verifier.Verify(path);
                var identity = new FileIdentity(path, FileReadStatus.Ok, sha, size, mtime, version, product, company, signature, null);
                _cache.Put(identity);
                return identity;
            }
            catch (FileNotFoundException) { return Missing(path, "file hilang saat dibuka"); }
            catch (DirectoryNotFoundException) { return Missing(path, "folder hilang saat dibuka"); }
            catch (UnauthorizedAccessException e)
            {
                return new FileIdentity(path, FileReadStatus.AccessDenied, null, size, mtime, null, null, null, null, e.Message);
            }
            catch (IOException e)
            {
                lastStatus = FileReadStatus.Locked;
                lastDetail = $"file terkunci/tidak bisa dibaca: {e.Message} (percobaan {attempt})";
                await Task.Delay(TimeSpan.FromSeconds(attempt), ct).ConfigureAwait(false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        return new FileIdentity(path, lastStatus, null, 0, default, null, null, null, null, lastDetail);
    }

    private static FileIdentity Missing(string path, string detail) =>
        new(path, FileReadStatus.Missing, null, 0, default, null, null, null, null, detail);

    public void Dispose() => _signal.Dispose();
}
