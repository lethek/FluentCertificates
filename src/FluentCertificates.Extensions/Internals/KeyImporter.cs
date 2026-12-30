using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;


namespace FluentCertificates.Internals;

/// <summary>
/// Picks the one key asked for out of the encoded keys on offer, and imports it.
/// </summary>
/// <remarks>
/// Every candidate is classified by its algorithm identifier before any key is created, so a key that was not
/// asked for is never loaded, and one this runtime cannot load does not stand in the way of one it can.
/// </remarks>
internal static class KeyImporter
{
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";


    internal static CertificateKey ImportPem(ReadOnlySpan<char> pem, KeyAlgorithmFamily? family)
    {
        var candidates = new List<KeyCandidate>();
        try {
            while (PemEncoding.TryFind(pem, out var fields)) {
                switch (pem[fields.Label]) {
                    case "PRIVATE KEY":
                        candidates.Add(ReadPkcs8(PemTools.DecodeBlock(pem, fields)));
                        break;
                    case "PUBLIC KEY":
                        candidates.Add(ReadSubjectPublicKeyInfo(PemTools.DecodeBlock(pem, fields)));
                        break;
                    case "RSA PRIVATE KEY":
                        candidates.Add(new(KeyEncoding.RsaPrivateKey, PemTools.DecodeBlock(pem, fields), KeyAlgorithmFamily.Rsa));
                        break;
                    case "EC PRIVATE KEY":
                        candidates.Add(new(KeyEncoding.EcPrivateKey, PemTools.DecodeBlock(pem, fields), KeyAlgorithmFamily.ECDsa));
                        break;
                    case "RSA PUBLIC KEY":
                        candidates.Add(new(KeyEncoding.RsaPublicKey, PemTools.DecodeBlock(pem, fields), KeyAlgorithmFamily.Rsa));
                        break;
                }
                pem = pem[fields.Location.End..];
            }
            return ImportOne(candidates, family);

        } finally {
            Clear(candidates);
        }
    }


    internal static CertificateKey ImportEncryptedPem(ReadOnlySpan<char> pem, ReadOnlySpan<char> password, KeyAlgorithmFamily? family)
    {
        var candidates = new List<KeyCandidate>();
        try {
            while (PemEncoding.TryFind(pem, out var fields)) {
                if (pem[fields.Label] is "ENCRYPTED PRIVATE KEY") {
                    candidates.Add(ReadEncryptedPkcs8(password, PemTools.DecodeBlock(pem, fields)));
                }
                pem = pem[fields.Location.End..];
            }
            return ImportOne(candidates, family);

        } finally {
            Clear(candidates);
        }
    }


    internal static CertificateKey ImportPkcs8(ReadOnlySpan<byte> source, KeyAlgorithmFamily? family)
        => ImportDer(ReadPkcs8(source.ToArray()), family);


    internal static CertificateKey ImportEncryptedPkcs8(ReadOnlySpan<char> password, ReadOnlySpan<byte> source, KeyAlgorithmFamily? family)
        => ImportDer(ReadEncryptedPkcs8(password, source.ToArray()), family);


    internal static CertificateKey ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source, KeyAlgorithmFamily? family)
        => ImportDer(ReadSubjectPublicKeyInfo(source.ToArray()), family);


    private static CertificateKey ImportDer(KeyCandidate candidate, KeyAlgorithmFamily? family)
    {
        try {
            return ImportOne([candidate], family);
        } finally {
            CryptographicOperations.ZeroMemory(candidate.Der);
        }
    }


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


    private static KeyCandidate ReadEncryptedPkcs8(ReadOnlySpan<char> password, byte[] der)
    {
        var info = Pkcs8PrivateKeyInfo.DecryptAndDecode(password, der, out var bytesRead);
        ThrowIfTrailing(der, bytesRead);
        return Classify(KeyEncoding.Pkcs8, info.Encode(), info.AlgorithmId.Value);
    }


    private static KeyCandidate ReadSubjectPublicKeyInfo(byte[] der)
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


    private static CertificateKey ImportOne(IReadOnlyList<KeyCandidate> candidates, KeyAlgorithmFamily? family)
    {
        //An elliptic-curve identifier does not say what the key is for, so it answers to either family
        var matches = candidates
            .Where(x => family == null
                || x.Family == family
                || (x.Family == KeyAlgorithmFamily.ECDsa && family == KeyAlgorithmFamily.ECDiffieHellman))
            .ToList();

        if (matches.Count != 1) {
            var wanted = family == null ? "key" : $"{family} key";
            throw new ArgumentException(matches.Count == 0
                ? $"The input holds no {wanted} that can be read by this method."
                : $"The input holds {matches.Count} keys that match. Exactly one {wanted} is required.");
        }

        var match = matches[0];
        var target = family ?? match.Family
            ?? throw new NotSupportedException($"Unsupported key algorithm: {match.Oid}");

        return Import(match, target);
    }


    private static CertificateKey Import(KeyCandidate candidate, KeyAlgorithmFamily family)
    {
        switch (family) {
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

            default:
                return ImportPostQuantum(candidate, family);
        }
    }


    private delegate void EcPrivateKeyImport(ReadOnlySpan<byte> source, out int bytesRead);


    /// <summary>ECDsa and ECDiffieHellman each declare SEC1 import themselves, so it is handed in.</summary>
    private static int ImportEc(AsymmetricAlgorithm key, KeyCandidate candidate, EcPrivateKeyImport importSec1)
    {
        if (candidate.Encoding != KeyEncoding.EcPrivateKey) {
            return ImportStandard(key, candidate);
        }
        importSec1(candidate.Der, out var bytesRead);
        return bytesRead;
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
            return new CertificateKey(key) { KnownHasPrivateKey = IsPrivate(candidate.Encoding) };
        } catch {
            key.Dispose();
            throw;
        }
    }


    private static CertificateKey ImportPostQuantum(KeyCandidate candidate, KeyAlgorithmFamily family)
    {
#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // The family was named by the caller or by the key itself
        var isPrivate = IsPrivate(candidate.Encoding);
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


    private static bool IsPrivate(KeyEncoding encoding)
        => encoding is KeyEncoding.Pkcs8 or KeyEncoding.RsaPrivateKey or KeyEncoding.EcPrivateKey;


    private static void ThrowIfTrailing(byte[] der, int bytesRead)
    {
        if (bytesRead != der.Length) {
            throw new CryptographicException("The key is followed by unexpected data.");
        }
    }


    private static void Clear(List<KeyCandidate> candidates)
    {
        foreach (var candidate in candidates) {
            CryptographicOperations.ZeroMemory(candidate.Der);
        }
    }
}
