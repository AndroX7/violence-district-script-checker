using System.Globalization;
using System.Text;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Report;

/// <summary>
/// Data event tidak boleh bisa memalsukan baris laporan: newline, karakter kontrol, karakter format Unicode
/// (mis. bidi override), dan pemisah kolom '|' di-escape. Panjang field dibatasi.
/// </summary>
public static class Sanitizer
{
    public static string Clean(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var sb = new StringBuilder(Math.Min(value.Length, maxLength) + 16);
        foreach (var ch in value)
        {
            if (sb.Length >= maxLength)
            {
                sb.Append(CultureInfo.InvariantCulture, $"…[dipotong {value.Length - maxLength}+ karakter]");
                break;
            }
            switch (ch)
            {
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                case '|': sb.Append('¦'); break;
                default:
                    var cat = char.GetUnicodeCategory(ch);
                    if (char.IsControl(ch) || cat is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                        sb.Append(CultureInfo.InvariantCulture, $"\\u{(int)ch:X4}");
                    else
                        sb.Append(ch);
                    break;
            }
        }
        return sb.ToString();
    }
}

/// <summary>Ganti prefix folder profil pengguna dengan %USERPROFILE% supaya nama akun Windows tidak tersebar.</summary>
public sealed class PathRedactor
{
    private readonly string? _profile;

    public PathRedactor(bool enabled, string? profileDir = null)
    {
        if (!enabled) return;
        var p = profileDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _profile = string.IsNullOrEmpty(p) ? null : p.TrimEnd('\\', '/');
    }

    public string Redact(string value)
    {
        if (_profile is null || value.Length < _profile.Length) return value;
        var idx = value.IndexOf(_profile, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return value;
        var sb = new StringBuilder(value.Length);
        var start = 0;
        while (idx >= 0)
        {
            sb.Append(value, start, idx - start).Append("%USERPROFILE%");
            start = idx + _profile.Length;
            idx = value.IndexOf(_profile, start, StringComparison.OrdinalIgnoreCase);
        }
        sb.Append(value, start, value.Length - start);
        return sb.ToString();
    }
}

public sealed class ReportFormatter
{
    public const string ColumnHeader =
        "Timestamp | Received | Written | EventId | Severity | EventType | Source | Evidence | Interpretation";

    private readonly int _maxField;
    private readonly PathRedactor _redactor;

    public ReportFormatter(int maxFieldLength, PathRedactor redactor)
    {
        _maxField = maxFieldLength;
        _redactor = redactor;
    }

    public static string SeverityText(Severity s) => s switch
    {
        Severity.High => "HIGH",
        Severity.Review => "REVIEW",
        _ => "INFO",
    };

    public string Format(Observation o, Severity severity, string interpretation, DateTimeOffset written)
    {
        var type = o.EventType;
        if (o.EnrichesEventId is not null) type += ".ENRICHMENT";
        var source = o.Origin switch
        {
            EventOrigin.Historical => "HISTORICAL:" + o.Source,
            EventOrigin.Simulation => "SIMULASI:" + o.Source,
            EventOrigin.CheckerSelf => "CHECKER_SELF:" + o.Source,
            _ => o.Source,
        };

        var evidence = new StringBuilder(256);
        if (o.Subject is not null) evidence.Append("subject=").Append(o.Subject).Append("; ");
        if (o.SubjectImage is not null && o.Get("subject_image") is null) evidence.Append("subject_image=").Append(o.SubjectImage).Append("; ");
        if (o.Actor is not null && o.Get("actor") is null) evidence.Append("actor=").Append(o.Actor).Append("; ");
        if (o.ActorImage is not null && o.Get("actor_image") is null) evidence.Append("actor_image=").Append(o.ActorImage).Append("; ");
        foreach (var kv in o.Evidence)
        {
            evidence.Append(kv.Key).Append('=').Append(Sanitizer.Clean(kv.Value, _maxField)).Append("; ");
        }
        if (evidence.Length >= 2) evidence.Length -= 2;

        return string.Join(" | ",
            Time.Iso(o.EventTime),
            Time.Iso(o.ReceivedTime),
            Time.Iso(written),
            o.EventId ?? o.EnrichesEventId ?? "-",
            SeverityText(severity),
            Sanitizer.Clean(type, 96),
            Sanitizer.Clean(source, 96),
            Sanitizer.Clean(_redactor.Redact(evidence.ToString()), _maxField * 6),
            Sanitizer.Clean(_redactor.Redact(interpretation), _maxField * 2));
    }

    public string FreeText(string text) => Sanitizer.Clean(_redactor.Redact(text), _maxField * 4);
}
