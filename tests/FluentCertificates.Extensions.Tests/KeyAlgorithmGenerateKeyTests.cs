using System.Security.Cryptography;

namespace FluentCertificates;

public class KeyAlgorithmGenerateKeyTests
{
    [Test]
    [Arguments("nistP256", "1.2.840.10045.3.1.7")]
    [Arguments("nistP384", "1.3.132.0.34")]
    [Arguments("nistP521", "1.3.132.0.35")]
    public async Task ECDsa_GeneratesAPrivateKeyOnTheNamedCurve(string curve, string oid)
    {
        using var key = KeyAlgorithm.ECDsa(ECCurve.CreateFromFriendlyName(curve)).GenerateKey();

        using var actual = ECDsa.Create();
        actual.ImportFromPem(key.ExportPkcs8PrivateKeyPem());

        await Assert.That(key.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(actual.ExportParameters(true).Curve.Oid.Value).IsEqualTo(oid);
    }


    [Test]
    public async Task ECDiffieHellman_GeneratesAPrivateKeyOnTheNamedCurve()
    {
        using var key = KeyAlgorithm.ECDiffieHellman(ECCurve.NamedCurves.nistP521).GenerateKey();

        using var actual = ECDiffieHellman.Create();
        actual.ImportFromPem(key.ExportPkcs8PrivateKeyPem());

        await Assert.That(key.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
        await Assert.That(actual.ExportParameters(true).Curve.Oid.Value).IsEqualTo("1.3.132.0.35");
    }


    [Test]
    public async Task RSA_GeneratesAPrivateKeyOfTheNamedSize()
    {
        using var key = KeyAlgorithm.RSA(3072).GenerateKey();

        using var actual = RSA.Create();
        actual.ImportFromPem(key.ExportPkcs8PrivateKeyPem());

        await Assert.That(key.Family).IsEqualTo(KeyAlgorithmFamily.Rsa);
        await Assert.That(actual.KeySize).IsEqualTo(3072);
    }


    [Test]
#pragma warning disable CS0618 // DSA is obsolete, but still generates
    public async Task DSA_GeneratesAPrivateKeyOfTheNamedSize()
    {
        using var key = KeyAlgorithm.DSA(1024).GenerateKey();

        using var actual = DSA.Create();
        actual.ImportFromPem(key.ExportPkcs8PrivateKeyPem());

        await Assert.That(key.Family).IsEqualTo(KeyAlgorithmFamily.Dsa);
        await Assert.That(actual.KeySize).IsEqualTo(1024);
    }
#pragma warning restore CS0618


    [Test]
    public async Task RSA_InvalidKeySize_ThrowsCryptographicException()
    {
        var generate = () => KeyAlgorithm.RSA(1023).GenerateKey();

        await Assert.That(generate).Throws<CryptographicException>();
    }


    [Test]
    public async Task ECDsa_CurveThePlatformDoesNotHave_ThrowsPlatformNotSupported()
        => await Assert.That(() => KeyAlgorithm.ECDsa(ECCurve.CreateFromValue("1.2.3.4")).GenerateKey())
            .ThrowsExactly<PlatformNotSupportedException>();


#if !NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001 // Post-quantum support is experimental
    [Test]
    public async Task PostQuantum_BeforeNet10_ThrowsPlatformNotSupported()
        => await Assert.That(() => KeyAlgorithm.MLDsa65.GenerateKey()).ThrowsExactly<PlatformNotSupportedException>();
#pragma warning restore FLUENTCERT001
#endif


    [Test]
    public async Task EachCall_GeneratesADifferentKey()
    {
        var algorithm = KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256);
        using var first = algorithm.GenerateKey();
        using var second = algorithm.GenerateKey();

        await Assert.That(first.ExportSubjectPublicKeyInfo().SequenceEqual(second.ExportSubjectPublicKeyInfo())).IsFalse();
    }


#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // Post-quantum support is experimental
    public static IEnumerable<KeyAlgorithm> PostQuantumAlgorithms() => KeyAlgorithm.PostQuantumAlgorithms;


    [Test]
    [MethodDataSource(nameof(PostQuantumAlgorithms))]
    public async Task PostQuantum_GeneratesAPrivateKeyOfTheNamedParameterSet(KeyAlgorithm algorithm)
    {
        if (!CanGenerate(algorithm) && PostQuantumGate.MaySkip(algorithm)) {
            Skip.Test($"{algorithm.Name} cannot be generated on this platform");
        }

        using var key = algorithm.GenerateKey();
        var pem = key.ExportPkcs8PrivateKeyPem();

        await Assert.That(key.Family).IsEqualTo(algorithm.Family);
        await Assert.That(ReadParameterSet(algorithm.Family, pem)).IsEqualTo(algorithm.Name);
    }


    private static string ReadParameterSet(KeyAlgorithmFamily family, string pem)
    {
        switch (family) {
            case KeyAlgorithmFamily.MLDsa: {
                using var key = MLDsa.ImportFromPem(pem);
                return key.Algorithm.Name;
            }
            case KeyAlgorithmFamily.SlhDsa: {
                using var key = SlhDsa.ImportFromPem(pem);
                return key.Algorithm.Name;
            }
            case KeyAlgorithmFamily.CompositeMLDsa: {
                using var key = CompositeMLDsa.ImportFromPem(pem);
                return key.Algorithm.Name;
            }
            default: {
                using var key = MLKem.ImportFromPem(pem);
                return key.Algorithm.Name;
            }
        }
    }


    //Asks the BCL rather than IsSupported, which answers whether a certificate can be built
    private static bool CanGenerate(KeyAlgorithm algorithm)
        => algorithm.Family switch {
            KeyAlgorithmFamily.MLDsa => MLDsa.IsSupported,
            KeyAlgorithmFamily.SlhDsa => SlhDsa.IsSupported,
            KeyAlgorithmFamily.CompositeMLDsa => CompositeMLDsa.IsSupported && CompositeMLDsa.IsAlgorithmSupported(
                (CompositeMLDsaAlgorithm)typeof(CompositeMLDsaAlgorithm).GetProperties()
                    .Where(x => x.PropertyType == typeof(CompositeMLDsaAlgorithm))
                    .Select(x => x.GetValue(null)!)
                    .Single(x => ((CompositeMLDsaAlgorithm)x).Name == algorithm.Name)),
            _ => MLKem.IsSupported
        };
#pragma warning restore FLUENTCERT001, SYSLIB5006
#endif
}
