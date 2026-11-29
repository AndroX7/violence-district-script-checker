using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Verifikasi Authenticode lokal (WinVerifyTrust) untuk tanda tangan embedded. Revocation online dimatikan
/// (WTD_REVOKE_NONE + cache only) supaya tidak ada akses jaringan. File sistem yang ditandatangani lewat katalog
/// akan tampil "NotSigned(embedded)"; karena itu status unsigned tidak pernah dipakai sebagai bukti sendirian.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinSignatureVerifier : ISignatureVerifier
{
    public bool IsAvailable => true;

    public SignatureInfo Verify(string path)
    {
        var status = VerifyEmbedded(path);
        string? signer = null;
        if (status is "Valid" or "Untrusted" or "Expired" || status.StartsWith("BadDigest", StringComparison.Ordinal))
            signer = TryGetSigner(path);
        return new SignatureInfo(status, signer);
    }

    private static string VerifyEmbedded(string path)
    {
        var pathPtr = Marshal.StringToCoTaskMemUni(path);
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pathPtr };
        var filePtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        var dataPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_DATA>());
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = filePtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
            };
            Marshal.StructureToPtr(data, dataPtr, false);
            var result = WinVerifyTrust(new IntPtr(-1), ref action, dataPtr);

            // Selalu tutup state verifikasi.
            data = Marshal.PtrToStructure<WINTRUST_DATA>(dataPtr);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPtr, true);
            _ = WinVerifyTrust(new IntPtr(-1), ref action, dataPtr);

            return unchecked((uint)result) switch
            {
                0 => "Valid",
                0x800B0100 => "NotSigned(embedded)",          // TRUST_E_NOSIGNATURE
                0x80096010 => "BadDigest",                    // TRUST_E_BAD_DIGEST
                0x800B0109 => "Untrusted(root)",              // CERT_E_UNTRUSTEDROOT
                0x800B0101 => "Expired",                      // CERT_E_EXPIRED
                0x800B0111 => "ExplicitlyDistrusted",         // TRUST_E_EXPLICIT_DISTRUST
                0x800B0004 => "Untrusted(subject)",           // TRUST_E_SUBJECT_NOT_TRUSTED
                0x80092026 => "BlockedBySecuritySettings",    // CRYPT_E_SECURITY_SETTINGS
                0x800B0003 => "UnknownSubjectForm",           // TRUST_E_SUBJECT_FORM_UNKNOWN
                var other => $"Error(0x{other:X8})",
            };
        }
        finally
        {
            Marshal.FreeCoTaskMem(dataPtr);
            Marshal.FreeCoTaskMem(filePtr);
            Marshal.FreeCoTaskMem(pathPtr);
        }
    }

    private static string? TryGetSigner(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return cert.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return null; }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }
}
