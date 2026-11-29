using System.Globalization;
using System.Text;

namespace RobloxChecker.Core.Report;

/// <summary>
/// Satu-satunya penulis laporan. Dipanggil hanya dari thread processor (antreannya adalah EventBus yang terbatas).
/// File dibuat dengan CreateNew sehingga laporan lama tidak pernah ditimpa. Ukuran dibatasi; ada ruang cadangan untuk ringkasan.
/// </summary>
public sealed class ReportWriter : IDisposable
{
    public const string FilePrefix = "Roblox_Check_Report_";
    private const string NewLine = "\r\n";

    private readonly FileStream _stream;
    private readonly StreamWriter _writer;
    private readonly long _maxBytes;
    private readonly long _reserveBytes;
    private readonly TimeSpan _flushInterval;
    private DateTimeOffset _lastFlush = DateTimeOffset.UtcNow;
    private bool _dirty;

    private ReportWriter(string path, FileStream stream, long maxBytes, long reserveBytes, TimeSpan flushInterval)
    {
        Path = path;
        _stream = stream;
        _writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), 32 * 1024);
        _maxBytes = maxBytes;
        _reserveBytes = Math.Min(reserveBytes, maxBytes / 2);
        _flushInterval = flushInterval;
    }

    public string Path { get; }
    public long BytesWritten { get; private set; }
    public bool LimitReached { get; private set; }
    public bool Failed { get; private set; }
    public string? FailureReason { get; private set; }
    public long LinesWritten { get; private set; }
    public event Action? LimitHit;

    public static string BuildFileName(DateTimeOffset now, string? tag = null) =>
        FilePrefix + (tag is null ? "" : tag + "_") + now.ToLocalTime().ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) + ".txt";

    /// <summary>Buat file baru di folder. Kalau nama sudah ada, tambahkan _2, _3, ... Tidak pernah menimpa.</summary>
    public static ReportWriter CreateNew(string directory, DateTimeOffset now, long maxBytes, long reserveBytes,
        TimeSpan flushInterval, string? tag = null)
    {
        var baseName = BuildFileName(now, tag);
        var stem = System.IO.Path.GetFileNameWithoutExtension(baseName);
        for (var i = 1; i <= 100; i++)
        {
            var name = i == 1 ? baseName : $"{stem}_{i}.txt";
            var path = System.IO.Path.Combine(directory, name);
            try
            {
                var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1, FileOptions.None);
                return new ReportWriter(path, stream, maxBytes, reserveBytes, flushInterval);
            }
            catch (IOException) when (File.Exists(path))
            {
                // nama sudah dipakai; coba nama berikutnya
            }
        }
        throw new IOException("Tidak bisa membuat nama file laporan yang unik.");
    }

    /// <summary>Tulis baris event. Return false kalau batas ukuran tercapai atau writer gagal.</summary>
    public bool WriteLine(string line, bool urgent)
    {
        if (Failed || LimitReached) return false;
        var size = Encoding.UTF8.GetByteCount(line) + NewLine.Length;
        if (BytesWritten + size > _maxBytes - _reserveBytes)
        {
            LimitReached = true;
            Flush(toDisk: true);
            LimitHit?.Invoke();
            return false;
        }
        return Append(line, size, urgent);
    }

    /// <summary>Untuk header dan ringkasan: boleh memakai ruang cadangan, tetap tidak melebihi batas total.</summary>
    public bool WriteReservedLine(string line)
    {
        if (Failed) return false;
        var size = Encoding.UTF8.GetByteCount(line) + NewLine.Length;
        if (BytesWritten + size > _maxBytes) return false;
        return Append(line, size, urgent: false);
    }

    private bool Append(string line, int size, bool urgent)
    {
        try
        {
            _writer.Write(line);
            _writer.Write(NewLine);
            BytesWritten += size;
            LinesWritten++;
            _dirty = true;
            if (urgent) Flush(toDisk: true);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            Fail(e);
            return false;
        }
    }

    public void FlushIfDue()
    {
        if (_dirty && DateTimeOffset.UtcNow - _lastFlush >= _flushInterval) Flush(toDisk: false);
    }

    public void Flush(bool toDisk)
    {
        if (Failed) return;
        try
        {
            _writer.Flush();
            if (toDisk) _stream.Flush(flushToDisk: true);
            _lastFlush = DateTimeOffset.UtcNow;
            _dirty = false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            Fail(e);
        }
    }

    private void Fail(Exception e)
    {
        Failed = true;
        FailureReason = e.Message;
    }

    public void Dispose()
    {
        try
        {
            if (!Failed) Flush(toDisk: true);
            _writer.Dispose();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            Fail(e);
        }
    }
}
