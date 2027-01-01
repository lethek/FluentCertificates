using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>Keys of every family, and what is needed to encrypt them.</summary>
internal static class TestKeys
{
    internal const string Password = "correct horse battery staple";

    internal static readonly PbeParameters Pbe = new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);


    public static IEnumerable<KeyAlgorithmFamily> GetClassicalFamilies()
    {
        yield return KeyAlgorithmFamily.Rsa;
#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
        yield return KeyAlgorithmFamily.Dsa;
#pragma warning restore CS0618
        yield return KeyAlgorithmFamily.ECDsa;
        yield return KeyAlgorithmFamily.ECDiffieHellman;
    }


#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here

    /// <summary>
    /// One set from each post-quantum family that any platform can currently put in a certificate.
    /// Composite ML-DSA has its own test, as no platform can sign a certificate with one.
    /// </summary>
    public static IEnumerable<KeyAlgorithm> GetPostQuantumSets()
    {
        yield return KeyAlgorithm.MLDsa65;
        yield return KeyAlgorithm.SlhDsaSha2_128f;
        yield return KeyAlgorithm.MLKem768;
    }


    internal static CertificateKey CreatePostQuantumKey(KeyAlgorithm algorithm)
    {
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
        return algorithm.Family switch {
            KeyAlgorithmFamily.MLDsa => new CertificateKey(MLDsa.GenerateKey(
                algorithm == KeyAlgorithm.MLDsa87 ? MLDsaAlgorithm.MLDsa87 : MLDsaAlgorithm.MLDsa65)),
            KeyAlgorithmFamily.SlhDsa => new CertificateKey(SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f)),
            _ => new CertificateKey(MLKem.GenerateKey(MLKemAlgorithm.MLKem768))
        };
#pragma warning restore SYSLIB5006
#else
        throw new PlatformNotSupportedException($"{algorithm.Name} requires .NET 10");
#endif
    }
#pragma warning restore FLUENTCERT001


    internal static CertificateKey CreateKey(KeyAlgorithmFamily family)
        => family switch {
            KeyAlgorithmFamily.Rsa => RSA.Create(2048),
#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
            //Windows attaches no DSA key over 1024 bits to a certificate
            KeyAlgorithmFamily.Dsa => DSA.Create(OperatingSystem.IsWindows() ? 1024 : 2048),
#pragma warning restore CS0618
            KeyAlgorithmFamily.ECDsa => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            KeyAlgorithmFamily.ECDiffieHellman => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384),
            _ => throw new ArgumentOutOfRangeException(nameof(family))
        };


    /// <summary>The DER of a private key encrypted with <see cref="Password"/>.</summary>
    internal static byte[] ExportEncryptedPkcs8(CertificateKey key)
    {
        var pem = key.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        return Convert.FromBase64String(pem[pem.IndexOf('\n')..pem.LastIndexOf("-----END", StringComparison.Ordinal)]);
    }
}
