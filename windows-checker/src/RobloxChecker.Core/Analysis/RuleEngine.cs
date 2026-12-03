using System.Globalization;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Analysis;

public sealed record Verdict(Severity Severity, string Interpretation, IndicatorMatch? Indicator = null);

/// <summary>
/// Aturan severity. Prinsip: deteksi tidak pernah berdasarkan nama proses, nama file, status unsigned,
/// lokasi file, atau keberadaan overlay saja. Temuan historis maksimal REVIEW.
/// Dokumentasi lengkap: docs/RULES.md.
/// </summary>
public sealed class RuleEngine
{
    // PROCESS_CREATE_THREAD 0x2, PROCESS_VM_OPERATION 0x8, PROCESS_VM_WRITE 0x20
    private const uint WriteCapableMask = 0x0002 | 0x0008 | 0x0020;
    // PROCESS_VM_READ 0x10
    public const uint MemoryAccessMask = WriteCapableMask | 0x0010;
    private static readonly TimeSpan UpdateGrace = TimeSpan.FromMinutes(10);

    private readonly IndicatorSet _indicators;
    private DateTimeOffset? _lastUpdateDetected;

    public RuleEngine(IndicatorSet indicators) => _indicators = indicators;

    public void NoteRobloxUpdate(DateTimeOffset at) => _lastUpdateDetected = at;

    public static bool IsWriteCapable(string? grantedAccess) =>
        TryParseAccess(grantedAccess, out var mask) && (mask & WriteCapableMask) != 0;

    public static bool IsWriteCapable(uint mask) => (mask & WriteCapableMask) != 0;

    /// <summary>Nama hak proses yang relevan, mis. "VM_READ|VM_WRITE". Bit lain tetap terlihat di nilai hex.</summary>
    public static string AccessNames(uint mask)
    {
        if ((mask & 0x1FFFFF) == 0x1FFFFF) return "PROCESS_ALL_ACCESS";
        var names = new List<string>(8);
        if ((mask & 0x0002) != 0) names.Add("CREATE_THREAD");
        if ((mask & 0x0008) != 0) names.Add("VM_OPERATION");
        if ((mask & 0x0010) != 0) names.Add("VM_READ");
        if ((mask & 0x0020) != 0) names.Add("VM_WRITE");
        if ((mask & 0x0040) != 0) names.Add("DUP_HANDLE");
        if ((mask & 0x0400) != 0) names.Add("QUERY_INFORMATION");
        if ((mask & 0x1000) != 0) names.Add("QUERY_LIMITED_INFORMATION");
        return names.Count == 0 ? "lainnya" : string.Join("|", names);
    }

    public static bool TryParseAccess(string? value, out uint mask)
    {
        mask = 0;
        if (string.IsNullOrWhiteSpace(value)) return false;
        var v = value.Trim();
        if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) v = v[2..];
        return uint.TryParse(v, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask);
    }

    public Verdict Classify(Observation o)
    {
        if (o.SeverityOverride is { } forced)
            return new Verdict(forced, o.InterpretationOverride ?? "");

        if (o.Origin == EventOrigin.CheckerSelf)
            return new Verdict(Severity.Info, "CHECKER_SELF_ACTIVITY: aktivitas checker ini sendiri (mis. membuka handle query terbatas). Bukan aktivitas executor.");

        var v = ClassifyCore(o);
        if (o.Origin == EventOrigin.Historical)
        {
            var capped = v.Severity == Severity.High ? Severity.Review : v.Severity;
            return v with
            {
                Severity = capped,
                Interpretation = "HISTORICAL: dari log sebelum sesi. Program yang pernah berjalan belum tentu dipakai untuk cheat. " + v.Interpretation,
            };
        }
        return v;
    }

    private Verdict ClassifyCore(Observation o)
    {
        var hashMatch = _indicators.MatchSha256(o.Get("sha256"));
        if (hashMatch is not null && o.EventType is not EventTypes.FileSnapshot)
        {
            return new Verdict(Severity.High,
                $"Hash file cocok dengan {hashMatch.Describe()}. Ini membuktikan file yang sama, BUKAN otomatis membuktikan cheating pada sesi ini.",
                hashMatch);
        }

        switch (o.EventType)
        {
            case EventTypes.SuspectedInjection:
                return new Verdict(Severity.High,
                    "Pola cocok dengan aturan SUSPECTED_INJECTION (thread jarak jauh + akses tulis dari proses yang sama). " +
                    "Penjelasan sah yang mungkin: overlay (Discord, Steam, NVIDIA, RTSS/MSI Afterburner, OBS game capture), debugger, " +
                    "atau software keamanan. Tinjau proses pelakunya; ini bukan konfirmasi cheat.");

            case EventTypes.ExecutorBehaviorSuspected:
                return o.Get("level") == "high"
                    ? new Verdict(Severity.High,
                        "EXECUTOR_BEHAVIOR_SUSPECTED: proses yang sama punya akses tulis/thread ke Roblox DAN bukti independen lain " +
                        $"({o.Get("signals")}). Tinjau path & hash pelaku. Bukan konfirmasi cheat; overlay/alat dev bisa memenuhi sebagian pola.")
                    : new Verdict(Severity.Review,
                        $"EXECUTOR_BEHAVIOR_SUSPECTED (keyakinan tinggi): {o.Get("signals")} pada proses yang sama. Pola ini khas executor " +
                        "(UI berkomunikasi dengan Roblox, folder autoexec/workspace, atau proses unsigned yang memegang handle memori Roblox), " +
                        "tapi tetap perlu ditinjau manusia.");

            case EventTypes.LocalIpcToRoblox:
                return new Verdict(Severity.Review,
                    "Roblox terhubung lewat TCP localhost ke proses lain. Executor memakai jalur ini untuk mengirim script dari UI ke Roblox; " +
                    "proxy, VPN lokal, overlay, dan alat dev juga bisa. Isi koneksi tidak dibaca.");

            case EventTypes.ExecutorFolderPattern:
                return new Verdict(Severity.Review,
                    $"Proses berjalan dari folder dengan struktur khas executor ({o.Get("markers")}). Struktur folder bisa ditiru/diubah; " +
                    "tinjau bersama sinyal lain dan daftar EXECUTOR_SCRIPT_CAPTURED.");

            case EventTypes.UnsignedUserProcess:
                return new Verdict(Severity.Info,
                    "Konteks: proses baru tanpa tanda tangan valid dari folder pengguna saat Roblox berjalan. Lokasi/unsigned saja bukan bukti.");

            case EventTypes.ExecutorScriptCaptured:
                if (o.Get("kind") == "autoexec")
                    return new Verdict(Severity.Review,
                        "Script di folder autoexec executor: dijalankan otomatis setiap executor attach ke Roblox. Isi disalin ke folder bukti (vault_file).");
                return o.Get("trigger") != "inventory" && o.Get("roblox_running") == "yes"
                    ? new Verdict(Severity.Review,
                        "Script dibuat/diubah di folder executor saat Roblox berjalan (mis. disimpan dari editor, writefile dari script yang jalan, " +
                        "atau file sementara sebelum eksekusi). Isi disalin ke folder bukti (vault_file).")
                    : new Verdict(Severity.Info,
                        "Script tersimpan di folder executor. Keberadaan file tidak membuktikan script pernah dijalankan. Isi disalin ke folder bukti (vault_file).");

            case EventTypes.ExecutorScriptDeleted:
                return o.Get("roblox_running") == "yes"
                    ? new Verdict(Severity.Review, "Script di folder executor dihapus saat Roblox berjalan (pola file sementara: tulis → jalankan → hapus).")
                    : new Verdict(Severity.Info, "Script di folder executor dihapus.");

            case EventTypes.RemoteThreadObserved:
                return new Verdict(Severity.Review,
                    "REMOTE_THREAD_OBSERVED: thread dibuat proses lain di dalam proses Roblox. Aktivitas tercatat; tanpa bukti lain " +
                    "ini belum berarti injection cheat (overlay dan alat sistem juga melakukannya).");

            case EventTypes.ProcessAccessObserved:
                return IsWriteCapable(o.Get("granted_access"))
                    ? new Verdict(Severity.Review,
                        "PROCESS_ACCESS_OBSERVED dengan hak tulis/operasi memori atau buat thread. Akses tercatat, tidak membuktikan memori " +
                        "telah dimodifikasi. Task manager, antivirus, dan overlay sering meminta hak ini.")
                    : new Verdict(Severity.Info, "PROCESS_ACCESS_OBSERVED dengan hak baca/query saja.");

            case EventTypes.ProcessHandleToRoblox:
                if (IsWriteCapable(o.Get("granted_access")))
                    return new Verdict(Severity.Review,
                        "Proses lain memegang handle ke Roblox dengan hak tulis/operasi memori atau buat thread (dari tabel handle Windows, tanpa Sysmon). " +
                        "Ini pola executor external/injector, tapi antivirus, debugger, dan overlay juga bisa memegang hak ini. " +
                        "Handle tercatat; tidak membuktikan memori telah diubah.");
                return SignedValid(o.Get("signature"))
                    ? new Verdict(Severity.Info,
                        "Proses bertanda tangan valid memegang handle baca memori ke Roblox (umum untuk antivirus, overlay, perekam).")
                    : new Verdict(Severity.Review,
                        "Proses tanpa tanda tangan valid memegang handle baca memori (VM_READ) ke Roblox. Executor external dan ESP membaca " +
                        "memori Roblox dengan cara ini; alat monitoring juga bisa. Tinjau path & hash pelaku.");

            case EventTypes.OverlayOverRoblox:
                if (o.Get("capture_hidden") == "yes")
                    return SignedValid(o.Get("signature"))
                        ? new Verdict(Severity.Review,
                            "Jendela dari proses bertanda tangan valid di atas Roblox disembunyikan dari screenshot/share screen " +
                            $"({o.Get("display_affinity")}). Pemain melihatnya, admin tidak. Beberapa aplikasi privasi/DRM melakukannya; tinjau penanda tangan.")
                        : new Verdict(Severity.Review,
                            "Jendela di atas Roblox dari proses tanpa tanda tangan valid DISEMBUNYIKAN dari screenshot/share screen " +
                            $"({o.Get("display_affinity")}): pemain melihatnya, admin yang menonton share screen tidak. ESP/menu cheat external " +
                            "memakai ini untuk lolos dari rekaman; overlay biasa (crosshair, FPS counter) tidak perlu menyembunyikan diri. Isi layar tidak diambil.");
                return SignedValid(o.Get("signature"))
                    ? new Verdict(Severity.Info,
                        "Overlay dari proses bertanda tangan valid di atas jendela Roblox (umum: Discord, NVIDIA, Steam, OBS, Medal, Xbox Game Bar).")
                    : new Verdict(Severity.Review,
                        "Jendela overlay klik-tembus (topmost + layered/transparan) dari proses tanpa tanda tangan valid menutupi jendela Roblox. " +
                        "ESP dan menu cheat external menggambar dengan cara ini; alat overlay pihak ketiga juga bisa. Isi layar tidak diambil.");

            case EventTypes.ExecutableProvenance:
                return new Verdict(Severity.Info,
                    "Asal-usul file dari proses yang memicu sinyal lain (tanda tangan, packer, waktu file, sumber download). " +
                    "Unsigned/ter-pack/hasil download saja bukan bukti; dipakai korelasi sebagai penguat.");

            case EventTypes.RobloxDirForeignBinary:
                return new Verdict(Severity.Review,
                    "DLL/EXE di folder versi Roblox yang tidak ditandatangani Roblox Corporation/Microsoft. Roblox memuat DLL dari foldernya sendiri " +
                    "lebih dulu, sehingga file seperti ini bisa menjadi DLL proxy/loader. Penjelasan lain: mod grafis (ReShade dll.), launcher pihak ketiga.");

            case EventTypes.ExecutorFolderFound:
                return new Verdict(Severity.Review,
                    $"Folder dengan struktur khas executor ({o.Get("markers")}) ditemukan di folder pengguna, walau programnya tidak berjalan. " +
                    "Menunjukkan executor pernah dipasang/diekstrak, bukan bahwa dipakai pada sesi ini. Lihat last_activity dan EXECUTOR_SCRIPT_CAPTURED.");

            case EventTypes.SuspiciousDriver:
                return new Verdict(Severity.Review,
                    $"Driver kernel aktif dengan ciri yang dipakai cheat berbasis driver ({o.Get("reasons")}). Driver pihak ketiga sah juga bisa memenuhi ini.");

            case EventTypes.DriverChangeDuringSession:
                return o.Get("suspicious") == "yes"
                    ? new Verdict(Severity.Review,
                        $"Driver dimuat selama sesi dengan ciri mencurigakan ({o.Get("reasons")}). Pola loader driver rentan: muat driver, petakan cheat, hapus driver.")
                    : new Verdict(Severity.Info, "Driver dimuat/berhenti selama sesi (perangkat USB, update, dan software sah juga melakukannya).");

            case EventTypes.CodeIntegrityStatus:
                return o.Get("concern") is { } concern
                    ? new Verdict(Severity.Review,
                        $"Konfigurasi keamanan kernel melemah: {concern}. Ini memudahkan pemuatan driver cheat; developer driver juga sering memakainya.")
                    : new Verdict(Severity.Info, "Status Code Integrity Windows normal.");

            case EventTypes.RobloxLogExecutorTrace:
                return new Verdict(Severity.Review,
                    $"Log Roblox berisi output/error script yang menyebut fungsi khusus executor ({o.Get("apis")}). Fungsi ini tidak tersedia untuk " +
                    "script game biasa, jadi biasanya berarti script dijalankan lewat executor di akun/PC ini. Script anti-exploit game " +
                    "yang mencetak nama fungsi juga bisa memicunya; lihat excerpt dan waktunya.");

            case EventTypes.HostsRobloxEntry:
                return new Verdict(Severity.Review,
                    $"File hosts mengalihkan atau memblokir domain Roblox ({o.Get("entries")}). Trik ini dipakai untuk menahan update " +
                    "Roblox supaya executor tetap cocok dengan versinya, atau memutus endpoint tertentu. Software biasa hampir tidak " +
                    "pernah mengubah entri domain Roblox; sisa tool lama atau pemblokir iklan agresif juga bisa.");

            case EventTypes.RobloxThreadUnbackedStart:
                return new Verdict(Severity.Review,
                    $"Thread di proses Roblox mulai berjalan dari memori tanpa file modul ({o.Get("region_type")}, {o.Get("thread_count")} thread). " +
                    "Ini jejak DLL yang di-inject secara manual map, dan tetap terlihat walau injector-nya sudah ditutup. Penjelasan lain: " +
                    "anti-cheat Roblox (Hyperion) atau overlay yang membuat kode sendiri di memori; rasio false positive belum diukur di PC nyata.");

            case EventTypes.PipeNearNewProcess:
                return new Verdict(Severity.Info,
                    "Named pipe baru muncul berdekatan dengan proses unsigned baru. Pengaitan berdasarkan waktu saja; dipakai korelator " +
                    "sebagai penguat (sinyal P), tidak pernah menjadi temuan sendiri.");

            case EventTypes.SystemProxyConfigured:
                return o.Get("local") == "yes"
                    ? new Verdict(Severity.Review,
                        $"Proxy sistem diarahkan ke program di PC ini ({o.Get("endpoints") ?? o.Get("pac")}). Ini cara kerja alat penyadap/pengubah " +
                        "lalu lintas (Fiddler, Charles, mitmproxy) untuk aplikasi yang memakai proxy sistem. Alat dev dan beberapa antivirus juga memakainya; " +
                        "lihat listener_image.")
                    : new Verdict(Severity.Info, "Proxy sistem non-lokal aktif (umum di jaringan kantor/sekolah). Alamatnya tidak dicatat.");

            case EventTypes.InterceptionRootCert:
                return o.Get("kind") == "interception_tool"
                    ? new Verdict(Severity.Review,
                        $"Root certificate alat penyadap HTTPS terpasang ({o.Get("subject")}). Dengan ini lalu lintas HTTPS bisa dibaca/diubah di PC ini. " +
                        "Developer web juga memasangnya; sertifikat lama yang tertinggal tidak berarti alatnya sedang dipakai.")
                    : new Verdict(Severity.Info,
                        "Root certificate buatan sendiri yang baru ditambahkan ke store pengguna. Konteks saja: alat dev (mkcert, IIS Express) juga membuatnya.");

            case EventTypes.NetworkTrafficTool:
                return new Verdict(Severity.Review,
                    $"Driver pengatur paket aktif ({o.Get("tool")}, {o.Get("when")}). Driver ini bisa menahan atau membuang paket per aplikasi, " +
                    "yang dipakai untuk lag switch. Pembatas bandwidth dan alat jaringan sah juga memakainya; tinjau bersama waktu match.");

            case EventTypes.VpnAdapterPresent:
                return new Verdict(Severity.Info, "Adapter VPN/tunnel aktif. Konteks saja; VPN sah sangat umum.");

            case EventTypes.CheckerStalled:
                return o.Get("roblox_running") == "yes"
                    ? new Verdict(Severity.Review,
                        $"Pemeriksaan checker berhenti {o.Get("gap_seconds")} dtk saat Roblox berjalan. Thread checker yang dibekukan (suspend) " +
                        "adalah cara mematikan pemeriksaan tanpa menutup jendelanya. Penjelasan lain: PC sleep/hibernate, beban sistem sangat berat.")
                    : new Verdict(Severity.Info, $"Pemeriksaan checker berhenti {o.Get("gap_seconds")} dtk (Roblox tidak berjalan).");

            case EventTypes.SessionCoverage:
                return new Verdict(Severity.Info, "Cakupan waktu sesi: berapa lama proses Roblox benar-benar dipantau.");

            case EventTypes.SecureBootStatus:
                return new Verdict(Severity.Info, o.Get("secure_boot") == "on"
                    ? "Secure Boot aktif."
                    : "Secure Boot tidak aktif. Ini konteks, bukan temuan: banyak PC normal begini; dibaca bersama status Code Integrity dan driver.");

            case EventTypes.HistoricalExecution:
                return o.Get("level") == "review"
                    ? new Verdict(Severity.Review,
                        o.Get("executor_root") is not null
                            ? "Program dari folder berpola executor pernah dijalankan (jejak eksekusi Windows)."
                            : "Program tanpa tanda tangan valid dan ter-pack dari folder pengguna pernah dijalankan (jejak eksekusi Windows).")
                    : new Verdict(Severity.Info,
                        "Program tanpa tanda tangan valid/ter-pack, atau yang filenya sudah dihapus, pernah dijalankan dari folder pengguna dalam rentang lookback.");

            case EventTypes.ProcessTamperingObserved:
                return new Verdict(Severity.High,
                    "Sysmon melaporkan image proses Roblox berbeda dari file di disk (process tampering). Bisa juga false positive Sysmon " +
                    "pada aplikasi tertentu atau update di tengah jalan; tinjau bersama event lain.");

            case EventTypes.ImageLoadObserved:
                return MatchName(o.Get("image_loaded")) ?? new Verdict(Severity.Info,
                    "Modul dimuat ke proses Roblox. Status tanda tangan/lokasi saja tidak dipakai sebagai bukti.");

            case EventTypes.DriverLoadObserved:
                var sig = o.Get("signature_status");
                return sig is not null && !sig.Equals("Valid", StringComparison.OrdinalIgnoreCase)
                    ? new Verdict(Severity.Review,
                        $"Driver dimuat selama sesi dengan status tanda tangan '{sig}'. Banyak driver pihak ketiga sah (RGB, VPN, anti-cheat). Tinjau asal driver.")
                    : new Verdict(Severity.Info, "Driver dimuat selama sesi.");

            case EventTypes.PipeCreated or EventTypes.PipeConnected:
                var pipe = _indicators.MatchPipe(o.Get("pipe_name"));
                return pipe is not null
                    ? new Verdict(Severity.Review, $"Nama pipe cocok dengan {pipe.Describe()}. Nama saja bukan bukti cheat.", pipe)
                    : new Verdict(Severity.Info, "Metadata named pipe yang melibatkan proses Roblox/proses terkait. Nama pipe asing bukan bukti cheat.");

            case EventTypes.NetworkConnectionObserved:
                return new Verdict(Severity.Info, "Metadata koneksi jaringan (tanpa isi). Alamat/domain asing bukan bukti cheat.");

            case EventTypes.ProcessSeen or EventTypes.ProcessCreateObserved:
                return MatchName(o.SubjectImage ?? o.Get("image")) ?? new Verdict(Severity.Info, "Proses tercatat.");

            case EventTypes.ProcessExited or EventTypes.ProcessTerminateObserved:
                return new Verdict(Severity.Info, "Proses berhenti.");

            case EventTypes.ModuleSeen:
                return MatchName(o.Get("path")) ?? new Verdict(Severity.Info,
                    "Modul tercatat di proses Roblox. Lokasi atau status unsigned saja tidak dijadikan indikasi.");

            case EventTypes.FileChanged or EventTypes.FileCreated or EventTypes.FileDeleted or EventTypes.FileRenamed:
                return ClassifyFileEvent(o);

            case EventTypes.FileIdentity or EventTypes.ModuleIdentity or EventTypes.ProcessIdentityInfo:
                return ClassifyIdentity(o);

            case EventTypes.AutorunRelated:
                return new Verdict(Severity.Info,
                    "Komponen startup/service/task/driver yang merujuk ke file dari temuan lain. Tidak dinonaktifkan; komponen pihak ketiga tidak otomatis berbahaya.");

            case EventTypes.MemoryMapSummary:
                return new Verdict(Severity.Info,
                    "Metadata peta memori. Region executable di luar modul atau RWX tidak otomatis berarti cheat: anti-cheat Roblox, " +
                    "runtime/JIT, dan overlay juga membuatnya.");

            case EventTypes.MonitoringGap:
                return new Verdict(Severity.Info, "MONITORING_GAP: sebagian data tidak terpantau; pemeriksaan pada rentang ini tidak lengkap.");

            case EventTypes.CheckUnavailable:
                return new Verdict(Severity.Info, "CHECK_UNAVAILABLE: pemeriksaan ini tidak dapat dilakukan; tidak ada kesimpulan dari bagian ini.");

            case EventTypes.RobloxUpdateDetected:
                return new Verdict(Severity.Info, "Folder versi Roblox baru muncul; kemungkinan update resmi. Perubahan file sekitar waktu ini dinilai dengan konteks update.");

            default:
                return new Verdict(Severity.Info, "");
        }
    }

    private static bool SignedValid(string? signature) =>
        signature is not null && signature.StartsWith("Valid", StringComparison.OrdinalIgnoreCase);

    private Verdict? MatchName(string? path)
    {
        var m = _indicators.MatchFileName(path);
        return m is null ? null
            : new Verdict(Severity.Review, $"Nama file cocok dengan {m.Describe()}. Nama file saja tidak cukup sebagai bukti.", m);
    }

    private Verdict ClassifyFileEvent(Observation o)
    {
        if (o.Get("scope") == "validation_dir")
            return new Verdict(Severity.Info, "VALIDASI: event file nyata dari folder uji tester (bukan instalasi Roblox). Hanya untuk memverifikasi pemantauan file.");
        var path = o.Get("path") ?? "";
        var ext = Path.GetExtension(path.Replace('\\', '/')).ToLowerInvariant();
        var recentUpdate = _lastUpdateDetected is { } u && (o.EventTime - u).Duration() <= UpdateGrace;
        if (recentUpdate)
            return new Verdict(Severity.Info, "Perubahan file di dekat waktu update Roblox terdeteksi; kemungkinan bagian dari update resmi.");

        if (ext is ".exe" or ".dll")
            return new Verdict(Severity.Review,
                "Executable/DLL di folder Roblox berubah selama sesi tanpa update terdeteksi. Penjelasan lain: updater Roblox, launcher " +
                "pihak ketiga (Bloxstrap/Fishstrap), antivirus. Lihat baris enrichment dengan EventId sama untuk hash/tanda tangan.");

        if (path.Contains("ClientSettings", StringComparison.OrdinalIgnoreCase))
            return new Verdict(Severity.Review,
                "Konfigurasi ClientSettings (FFlag) berubah. Umum dilakukan launcher seperti Bloxstrap/Fishstrap; tinjau isinya secara manual.");

        return new Verdict(Severity.Info, "Perubahan file konfigurasi di folder Roblox.");
    }

    private Verdict ClassifyIdentity(Observation o)
    {
        if (o.Get("baseline_result") == "mismatch")
            return new Verdict(Severity.High,
                "INTEGRITY_MISMATCH: hash berbeda dari baseline tepercaya untuk versi Roblox yang sama. Penjelasan lain: baseline salah/kedaluwarsa, update parsial, kerusakan disk.");

        var sig = o.Get("signature");
        var inRoblox = o.Get("scope") == "roblox_install";
        if (inRoblox && sig is not null && sig.StartsWith("BadDigest", StringComparison.Ordinal))
            return new Verdict(Severity.High,
                "Tanda tangan digital file Roblox tidak cocok dengan isinya (file diubah setelah ditandatangani). Penjelasan lain: unduhan/update rusak, kerusakan disk.");

        if (o.Get("changed_vs_snapshot") == "yes")
            return new Verdict(Severity.Review,
                "Isi file berbeda dari snapshot awal sesi. Snapshot bukan bukti file asli; ini hanya menunjukkan perubahan selama sesi.");

        var signer = _indicators.MatchSigner(o.Get("signer"));
        if (signer is not null)
            return new Verdict(Severity.Review, $"Penanda tangan cocok dengan {signer.Describe()}.", signer);

        if (o.Get("baseline_result") == "match")
            return new Verdict(Severity.Info, "Hash cocok dengan baseline tepercaya untuk versi ini.");

        return new Verdict(Severity.Info, "Identitas file (enrichment). Unsigned/lokasi tidak dipakai sebagai bukti.");
    }
}
