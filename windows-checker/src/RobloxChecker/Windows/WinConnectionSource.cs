using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) untuk IPv4 dan IPv6. Hanya metadata koneksi (alamat, port, state, PID pemilik);
/// isi lalu lintas tidak dibaca. Tidak butuh admin dan tidak membuka handle ke proses.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinConnectionSource : IConnectionSource
{
    private const string Api = "GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)";

    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 x DWORD).
    private const int Row4Size = 24;
    // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid.
    private const int Row6Size = 56;

    public ProbeResult<IReadOnlyList<TcpConnection>> SnapshotTcp()
    {
        var list = new List<TcpConnection>(512);
        var v4 = Read(AF_INET, Row4Size, list, ParseRow4);
        if (v4 != 0) return ProbeResult<IReadOnlyList<TcpConnection>>.Fail(ProbeStatus.Error, Win32Errors.Describe(Api + " AF_INET", (int)v4), Api, (int)v4);
        // IPv6 bisa dinonaktifkan; kegagalan di sini tidak membatalkan hasil IPv4.
        Read(AF_INET6, Row6Size, list, ParseRow6);
        return ProbeResult<IReadOnlyList<TcpConnection>>.Ok(list);
    }

    private delegate TcpConnection RowParser(ReadOnlySpan<byte> row);

    private static uint Read(int family, int rowSize, List<TcpConnection> into, RowParser parse)
    {
        uint size = 0;
        var rc = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
        for (var attempt = 0; attempt < 4 && rc == ERROR_INSUFFICIENT_BUFFER; attempt++)
        {
            size += 4096; // tabel bisa bertambah di antara dua panggilan
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                rc = GetExtendedTcpTable(buffer, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
                if (rc != 0) continue;
                var bytes = new byte[size];
                Marshal.Copy(buffer, bytes, 0, (int)size);
                var span = bytes.AsSpan();
                var count = BinaryPrimitives.ReadUInt32LittleEndian(span);
                for (var i = 0; i < count; i++)
                {
                    var offset = 4 + i * rowSize;
                    if (offset + rowSize > span.Length) break;
                    into.Add(parse(span.Slice(offset, rowSize)));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return rc;
    }

    private static TcpConnection ParseRow4(ReadOnlySpan<byte> r) => new(
        OwnerPid: (int)U32(r, 20),
        LocalAddress: new IPAddress(r.Slice(4, 4)).ToString(),
        LocalPort: Port(r, 8),
        RemoteAddress: new IPAddress(r.Slice(12, 4)).ToString(),
        RemotePort: Port(r, 16),
        State: StateName(U32(r, 0)));

    private static TcpConnection ParseRow6(ReadOnlySpan<byte> r) => new(
        OwnerPid: (int)U32(r, 52),
        LocalAddress: new IPAddress(r.Slice(0, 16)).ToString(),
        LocalPort: Port(r, 20),
        RemoteAddress: new IPAddress(r.Slice(24, 16)).ToString(),
        RemotePort: Port(r, 44),
        State: StateName(U32(r, 48)));

    private static uint U32(ReadOnlySpan<byte> r, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(r.Slice(offset, 4));

    // Port disimpan dalam network byte order di 2 byte pertama DWORD.
    private static int Port(ReadOnlySpan<byte> r, int offset) => (r[offset] << 8) | r[offset + 1];

    private static string StateName(uint s) => s switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN_" + s,
    };
}
