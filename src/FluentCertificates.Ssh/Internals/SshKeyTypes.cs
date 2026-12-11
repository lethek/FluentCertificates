using System.Security.Cryptography;


namespace FluentCertificates;

/// <summary>The SSH key types the package supports, and what each one implies.</summary>
internal static class SshKeyTypes
{
    public const string Rsa = "ssh-rsa";
    public const string Ed25519 = "ssh-ed25519";
    public const string NistP256 = "ecdsa-sha2-nistp256";
    public const string NistP384 = "ecdsa-sha2-nistp384";
    public const string NistP521 = "ecdsa-sha2-nistp521";

    /// <summary>ML-DSA-44 + Ed25519, from draft-ietf-sshm-composite-sigs-01; OpenSSH 10.6p1 is the first release with this name.</summary>
    public const string MLDsa44Ed25519 = "ssh-mldsa44-ed25519";

    public const string RsaSha256 = "rsa-sha2-256";
    public const string RsaSha512 = "rsa-sha2-512";

    public const int Ed25519KeySize = 32;
    public const int Ed25519SignatureSize = 64;

    public const int MLDsa44KeySize = 1312;
    public const int MLDsa44SignatureSize = 2420;

    /// <summary>The suffix that turns a classical key type into its OpenSSH certificate type.</summary>
    public const string CertificateSuffix = "-cert-v01@openssh.com";

    /// <summary>The suffix draft-ietf-sshm-composite-sigs-01 gives the hybrid types' certificate types instead.</summary>
    public const string HybridCertificateSuffix = "-cert";


    /// <summary>
    /// An SSH elliptic curve: its RFC 5656 identifier, field size in bytes, the .NET named curve, and the hash
    /// its signatures use.
    /// </summary>
    public sealed record Curve(string KeyType, string Identifier, int FieldSize, ECCurve NamedCurve, HashAlgorithmName Hash);


    public static readonly Curve P256 = new(NistP256, "nistp256", 32, ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);
    public static readonly Curve P384 = new(NistP384, "nistp384", 48, ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);
    public static readonly Curve P521 = new(NistP521, "nistp521", 66, ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512);

    private static readonly string[] SupportedKeyTypes = [Rsa, Ed25519, NistP256, NistP384, NistP521, MLDsa44Ed25519];


    /// <exception cref="NotSupportedException">Thrown when <paramref name="keyType"/> is a certificate or unsupported.</exception>
    public static void ThrowIfUnsupported(string keyType)
    {
        if (keyType.EndsWith(CertificateSuffix, StringComparison.Ordinal) || GetCertifiedKeyType(keyType) != null) {
            throw new NotSupportedException($"'{keyType}' is an OpenSSH certificate, not a public key");
        }

        if (!SupportedKeyTypes.Contains(keyType)) {
            throw new NotSupportedException($"SSH key type '{keyType}' is not supported");
        }
    }


    /// <summary>Gets the certificate type for a supported key type.</summary>
    public static string GetCertificateType(string keyType)
        => keyType == MLDsa44Ed25519
            ? keyType + HybridCertificateSuffix
            : keyType + CertificateSuffix;


    /// <summary>
    /// Gets the key type a certificate type certifies, or <see langword="null"/> when it is not the certificate
    /// type of a supported key type.
    /// </summary>
    public static string? GetCertifiedKeyType(string certificateType)
        => SupportedKeyTypes.FirstOrDefault(keyType => GetCertificateType(keyType) == certificateType);


    /// <summary>
    /// Gets how many SSH strings follow the key type in a public key blob, which a certificate carries after
    /// its nonce. An RSA key's two mpints and an ECDSA key's curve name and point count as two.
    /// </summary>
    public static int GetPublicKeyFieldCount(string keyType)
        => keyType is Ed25519 or MLDsa44Ed25519 ? 1 : 2;


    /// <summary>Creates the exception for a key algorithm SSH does not support.</summary>
    /// <param name="algorithm">The algorithm, as the message names it.</param>
    public static NotSupportedException CreateUnsupportedAlgorithmException(string algorithm)
        => new($"SSH supports RSA, ECDSA and Ed25519 keys, not {algorithm}");


    /// <summary>
    /// Gets the RSA signature format for a hash, or <see langword="null"/> for any hash other than SHA-256 and
    /// SHA-512. SHA-1 <c>ssh-rsa</c> is deliberately absent.
    /// </summary>
    public static string? GetRsaSignatureFormat(HashAlgorithmName hash)
        => hash == HashAlgorithmName.SHA256 ? RsaSha256
            : hash == HashAlgorithmName.SHA512 ? RsaSha512
            : null;


    /// <summary>The inverse of <see cref="GetRsaSignatureFormat"/>.</summary>
    public static HashAlgorithmName? GetRsaSignatureHash(string format)
        => format switch {
            RsaSha256 => HashAlgorithmName.SHA256,
            RsaSha512 => HashAlgorithmName.SHA512,
            _ => null
        };


    public static Curve GetCurve(string keyType)
        => keyType switch {
            NistP256 => P256,
            NistP384 => P384,
            NistP521 => P521,
            _ => throw new NotSupportedException($"SSH key type '{keyType}' is not an elliptic-curve type")
        };


    /// <summary>
    /// Finds the SSH curve for a .NET named curve, matching on its OID value or, where the platform gives
    /// only a friendly name, on that.
    /// </summary>
    /// <exception cref="NotSupportedException">Thrown when the curve is not nistP256, nistP384 or nistP521.</exception>
    public static Curve GetCurve(ECCurve curve)
    {
        if (curve.IsNamed) {
            foreach (var candidate in (Curve[])[P256, P384, P521]) {
                var named = candidate.NamedCurve.Oid;
                if ((curve.Oid.Value != null && curve.Oid.Value == named.Value)
                    || String.Equals(curve.Oid.FriendlyName, named.FriendlyName, StringComparison.OrdinalIgnoreCase)) {
                    return candidate;
                }
            }
        }

        var name = curve.IsNamed ? curve.Oid.FriendlyName ?? curve.Oid.Value : "explicit";
        throw new NotSupportedException($"SSH supports ECDSA keys on nistP256, nistP384 and nistP521 only, not {name}");
    }
}
