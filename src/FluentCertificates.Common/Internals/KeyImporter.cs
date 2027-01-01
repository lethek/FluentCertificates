using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Numerics;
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


    /// <summary>
    /// Reads a certificate's ECDsa public key, as <see cref="X509Certificate2"/> does, and also where the platform
    /// cannot read the point because it is compressed.
    /// </summary>
    /// <returns>A new key, owned by the caller, or null if the certificate does not offer an ECDsa key.</returns>
    internal static ECDsa? GetECDsaPublicKey(X509Certificate2 cert)
    {
        try {
            return cert.GetECDsaPublicKey();

        } catch (CryptographicException) when (TryDecompressPoint(cert.PublicKey.ExportSubjectPublicKeyInfo(), out var whole)) {
            var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(whole, out _);
            return key;
        }
    }


    /// <summary>Rewrites a public key whose elliptic-curve point is compressed with the whole point.</summary>
    /// <remarks>
    /// Not every platform imports a compressed point directly. Most read one out of a certificate, so a throwaway
    /// certificate is made to carry it. Windows does not, so there the point is computed.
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
            //Windows reads no compressed point at all
            return TryComputePoint(publicKey, out uncompressed);
        }
    }


    /// <summary>Solves the curve's equation for the y coordinate which a compressed point leaves out.</summary>
    /// <returns>
    /// False if no point of the curve has the x coordinate, or the curve's prime is not 3 modulo 4, which the square
    /// root here relies on.
    /// </returns>
    private static bool TryComputePoint(PublicKey publicKey, [NotNullWhen(true)] out byte[]? uncompressed)
    {
        uncompressed = null;
        var point = publicKey.EncodedKeyValue.RawData;
        //A curve over a binary field has no prime
        if (!TryReadCurve(publicKey, out var curve) || curve.Prime is null) {
            return false;
        }

        var prime = ReadUnsigned(curve.Prime);
        var size = curve.Prime.Length;
        var x = ReadUnsigned(point.AsSpan(1));
        if (point.Length != 1 + size || prime % 4 != 3 || x >= prime) {
            return false;
        }
        var square = (BigInteger.ModPow(x, 3, prime) + ReadUnsigned(curve.A!) * x + ReadUnsigned(curve.B!)) % prime;
        var y = BigInteger.ModPow(square, (prime + 1) / 4, prime);
        if (y * y % prime != square) {
            return false;
        }
        if ((int)(y % 2) != (point[0] & 1)) {
            y = prime - y;
        }

        var whole = new byte[1 + 2 * size];
        whole[0] = 4;
        point.AsSpan(1).CopyTo(whole.AsSpan(1));
        var bytes = y.ToByteArray(isUnsigned: true, isBigEndian: true);
        bytes.CopyTo(whole.AsSpan(whole.Length - bytes.Length));
        uncompressed = new PublicKey(publicKey.Oid, publicKey.EncodedParameters, new AsnEncodedData(whole))
            .ExportSubjectPublicKeyInfo();
        return true;
    }


    /// <returns>False if the key does not name a curve which this platform has.</returns>
    private static bool TryReadCurve(PublicKey publicKey, out ECCurve curve)
    {
        try {
            var oid = new AsnReader(publicKey.EncodedParameters.RawData, AsnEncodingRules.DER).ReadObjectIdentifier();
            using var generated = ECDsa.Create(ECCurve.CreateFromValue(oid));
            curve = generated.ExportExplicitParameters(false).Curve;
            return true;

        } catch (Exception ex) when (ex is CryptographicException or AsnContentException or PlatformNotSupportedException) {
            curve = default;
            return false;
        }
    }


    private static BigInteger ReadUnsigned(ReadOnlySpan<byte> bytes)
        => new(bytes, isUnsigned: true, isBigEndian: true);


    private static int ImportStandard(AsymmetricAlgorithm key, KeyCandidate candidate)
    {
        int bytesRead;
        if (candidate.Encoding == KeyEncoding.SubjectPublicKeyInfo) {
            try {
                key.ImportSubjectPublicKeyInfo(candidate.Der, out bytesRead);
            } catch (PlatformNotSupportedException ex) when (key is ECDsa or ECDiffieHellman
                && TryReadCurve(PublicKey.CreateFromSubjectPublicKeyInfo(candidate.Der, out _), out _)) {
                //Windows says this of a point off a curve which it does have
                throw new CryptographicException("The point is not on the curve.", ex);
            }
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
