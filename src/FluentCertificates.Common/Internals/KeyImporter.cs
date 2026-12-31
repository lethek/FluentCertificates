using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;


namespace FluentCertificates.Internals;

/// <summary>
/// Classifies encoded keys by algorithm, and imports them.
/// </summary>
/// <remarks>
/// The two are separate so that a key that was not asked for is never imported, and one this runtime cannot
/// import does not stand in the way of one it can.
/// </remarks>
internal static class KeyImporter
{
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";


    internal static KeyCandidate ReadPkcs8(byte[] der)
    {
        //Until it is handed back as a candidate, nothing else will clear this copy of a private key
        try {
            var info = Pkcs8PrivateKeyInfo.Decode(der, out var bytesRead, skipCopy: true);
            ThrowIfTrailing(der, bytesRead);
            return Classify(KeyEncoding.Pkcs8, der, info.AlgorithmId.Value);

        } catch {
            CryptographicOperations.ZeroMemory(der);
            throw;
        }
    }


    internal static KeyCandidate ReadEncryptedPkcs8(ReadOnlySpan<char> password, byte[] der)
    {
        var info = Pkcs8PrivateKeyInfo.DecryptAndDecode(password, der, out var bytesRead);
        ThrowIfTrailing(der, bytesRead);
        return Classify(KeyEncoding.Pkcs8, info.Encode(), info.AlgorithmId.Value);
    }


    internal static KeyCandidate ReadSubjectPublicKeyInfo(byte[] der)
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(der, out var bytesRead);
        ThrowIfTrailing(der, bytesRead);
        return Classify(KeyEncoding.SubjectPublicKeyInfo, der, publicKey.Oid.Value);
    }


    private static KeyCandidate Classify(KeyEncoding encoding, byte[] der, string? oid)
    {
#pragma warning disable FLUENTCERT001 // Recognising a key is not opting in to the post-quantum surface
        KeyAlgorithmFamily? family = oid switch {
            Oids.Rsa => KeyAlgorithmFamily.Rsa,
#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
            Oids.Dsa => KeyAlgorithmFamily.Dsa,
#pragma warning restore CS0618
            EcPublicKeyOid => KeyAlgorithmFamily.ECDsa,
            _ => KeyAlgorithm.PostQuantumAlgorithms.FirstOrDefault(x => x.Oid == oid)?.Family
        };
#pragma warning restore FLUENTCERT001
        return new(encoding, der, family, oid);
    }


    /// <summary>Whether a key can be imported as a family.</summary>
    /// <remarks>An elliptic-curve identifier does not say what the key is for, so it answers to either family.</remarks>
    internal static bool IsOfFamily(KeyCandidate candidate, KeyAlgorithmFamily family)
        => candidate.Family == family
            || (candidate.Family == KeyAlgorithmFamily.ECDsa && family == KeyAlgorithmFamily.ECDiffieHellman);


    /// <param name="candidate">The key to import. Its buffer is left for the caller to clear.</param>
    /// <param name="family">The family to read it as, or <see langword="null"/> to take it from the key.</param>
    /// <returns>A new key, owned by the caller.</returns>
    /// <exception cref="NotSupportedException">The library or platform cannot handle the key.</exception>
    /// <exception cref="CryptographicException">The key is malformed.</exception>
    internal static CertificateKey Import(KeyCandidate candidate, KeyAlgorithmFamily? family)
    {
        switch (family ?? candidate.Family) {
            case null:
                throw new NotSupportedException($"Unsupported key algorithm: {candidate.Oid}");

            case KeyAlgorithmFamily.Rsa:
                return ImportClassical(RSA.Create(), candidate, static (key, x) => {
                    int bytesRead;
                    switch (x.Encoding) {
                        case KeyEncoding.RsaPrivateKey:
                            key.ImportRSAPrivateKey(x.Der, out bytesRead);
                            break;
                        case KeyEncoding.RsaPublicKey:
                            key.ImportRSAPublicKey(x.Der, out bytesRead);
                            break;
                        case KeyEncoding.SubjectPublicKeyInfo:
                            key.ImportSubjectPublicKeyInfo(x.Der, out bytesRead);
                            break;
                        default:
                            key.ImportPkcs8PrivateKey(x.Der, out bytesRead);
                            break;
                    }
                    return bytesRead;
                });

#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
            case KeyAlgorithmFamily.Dsa:
                return ImportClassical(DSA.Create(), candidate, ImportStandard);
#pragma warning restore CS0618

            case KeyAlgorithmFamily.ECDsa:
                return ImportClassical(ECDsa.Create(), candidate, static (key, x) => ImportEc(key, x, key.ImportECPrivateKey));

            case KeyAlgorithmFamily.ECDiffieHellman:
                return ImportClassical(ECDiffieHellman.Create(), candidate, static (key, x) => ImportEc(key, x, key.ImportECPrivateKey));

            case { } postQuantum:
                return ImportPostQuantum(candidate, postQuantum);
        }
    }


    private delegate void EcPrivateKeyImport(ReadOnlySpan<byte> source, out int bytesRead);


    /// <summary>ECDsa and ECDiffieHellman each declare SEC1 import themselves, so it is handed in.</summary>
    private static int ImportEc(AsymmetricAlgorithm key, KeyCandidate candidate, EcPrivateKeyImport importSec1)
    {
        if (candidate.Encoding == KeyEncoding.SubjectPublicKeyInfo && TryDecompressPoint(candidate.Der, out var uncompressed)) {
            key.ImportSubjectPublicKeyInfo(uncompressed, out _);
            //The original was already checked for trailing data, when it was classified
            return candidate.Der.Length;
        }
        if (candidate.Encoding != KeyEncoding.EcPrivateKey) {
            return ImportStandard(key, candidate);
        }
        importSec1(candidate.Der, out var bytesRead);
        return bytesRead;
    }


    /// <summary>Rewrites a public key whose elliptic-curve point is compressed with the whole point.</summary>
    /// <remarks>
    /// Not every platform imports a compressed point directly, but each reads one out of a certificate, so a
    /// throwaway certificate is made to carry it.
    /// </remarks>
    /// <returns>False if the point is not compressed or cannot be read, leaving the direct import to report it.</returns>
    private static bool TryDecompressPoint(byte[] der, [NotNullWhen(true)] out byte[]? uncompressed)
    {
        uncompressed = null;
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(der, out _);
        if (publicKey.EncodedKeyValue.RawData is not [2 or 3, ..]) {
            return false;
        }
        try {
            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var name = new X500DistinguishedName("CN=Decompress");
            var request = new CertificateRequest(name, publicKey, HashAlgorithmName.SHA256);
            using var cert = request.Create(name, X509SignatureGenerator.CreateForECDsa(signer),
                DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddDays(1), [1]);
            using var key = cert.GetECDsaPublicKey();
            uncompressed = key?.ExportSubjectPublicKeyInfo();
            return uncompressed != null;

        } catch (CryptographicException) {
            return false;
        }
    }


    private static int ImportStandard(AsymmetricAlgorithm key, KeyCandidate candidate)
    {
        int bytesRead;
        if (candidate.Encoding == KeyEncoding.SubjectPublicKeyInfo) {
            key.ImportSubjectPublicKeyInfo(candidate.Der, out bytesRead);
        } else {
            key.ImportPkcs8PrivateKey(candidate.Der, out bytesRead);
        }
        return bytesRead;
    }


    private static CertificateKey ImportClassical<T>(T key, KeyCandidate candidate, Func<T, KeyCandidate, int> import)
        where T : AsymmetricAlgorithm
    {
        try {
            ThrowIfTrailing(candidate.Der, import(key, candidate));
            return new CertificateKey(key) { KnownHasPrivateKey = candidate.IsPrivate };
        } catch {
            key.Dispose();
            throw;
        }
    }


    private static CertificateKey ImportPostQuantum(KeyCandidate candidate, KeyAlgorithmFamily family)
    {
#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // The family was named by the caller or by the key itself
        var isPrivate = candidate.IsPrivate;
        var der = candidate.Der;
        var key = family switch {
            KeyAlgorithmFamily.MLDsa => new CertificateKey(isPrivate
                ? MLDsa.ImportPkcs8PrivateKey(der)
                : MLDsa.ImportSubjectPublicKeyInfo(der)),
            KeyAlgorithmFamily.SlhDsa => new CertificateKey(isPrivate
                ? SlhDsa.ImportPkcs8PrivateKey(der)
                : SlhDsa.ImportSubjectPublicKeyInfo(der)),
            KeyAlgorithmFamily.CompositeMLDsa => new CertificateKey(isPrivate
                ? CompositeMLDsa.ImportPkcs8PrivateKey(der)
                : CompositeMLDsa.ImportSubjectPublicKeyInfo(der)),
            KeyAlgorithmFamily.MLKem => new CertificateKey(isPrivate
                ? MLKem.ImportPkcs8PrivateKey(der)
                : MLKem.ImportSubjectPublicKeyInfo(der)),
            _ => throw new NotSupportedException($"Unsupported key family: {family}")
        };
        key.KnownHasPrivateKey = isPrivate;
        return key;
#pragma warning restore FLUENTCERT001, SYSLIB5006
#else
        throw new PlatformNotSupportedException($"{family} keys require .NET 10 or later.");
#endif
    }


    private static void ThrowIfTrailing(byte[] der, int bytesRead)
    {
        if (bytesRead != der.Length) {
            throw new CryptographicException("The key is followed by unexpected data.");
        }
    }
}
