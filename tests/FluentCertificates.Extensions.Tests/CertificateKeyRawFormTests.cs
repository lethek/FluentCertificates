using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>What a key says its algorithm is, and its raw forms.</summary>
public class CertificateKeyRawFormTests
{
    public static IEnumerable<KeyAlgorithm> GetCurves()
    {
        foreach (var curve in new[] { ECCurve.NamedCurves.nistP256, ECCurve.NamedCurves.nistP384, ECCurve.NamedCurves.nistP521 }) {
            yield return KeyAlgorithm.ECDsa(curve);
            yield return KeyAlgorithm.ECDiffieHellman(curve);
        }
    }


    [Test]
    [MethodDataSource(nameof(GetCurves))]
    public async Task EcKey_ReportsItsCurveAndRoundTripsItsRawForms(KeyAlgorithm algorithm)
    {
        using var key = CreateEc(algorithm);
        var expected = key.AsAsymmetricAlgorithm is ECDsa ecdsa
            ? ecdsa.ExportParameters(true)
            : ((ECDiffieHellman)key.AsAsymmetricAlgorithm!).ExportParameters(true);
        byte[] point = [4, .. expected.Q.X!, .. expected.Q.Y!];

        await Assert.That(key.GetKeyAlgorithm()).IsEqualTo(algorithm);
        await Assert.That(key.ExportRawPublicKey().SequenceEqual(point)).IsTrue();
        await Assert.That(key.ExportRawPrivateKey().SequenceEqual(expected.D!)).IsTrue();

        using var imported = algorithm.ImportRawPublicKey(point);
        await Assert.That(imported.HasPrivateKey).IsFalse();
        await Assert.That(imported.GetKeyAlgorithm()).IsEqualTo(algorithm);
        await Assert.That(imported.ExportSubjectPublicKeyInfo().SequenceEqual(key.ExportSubjectPublicKeyInfo())).IsTrue();
        await Assert.That(() => imported.ExportRawPrivateKey()).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportRawPublicKey_RefusesWrongLengthsFormsAndPointsOffTheCurve()
    {
        foreach (var algorithm in new[] { KeyAlgorithm.ECDsa(), KeyAlgorithm.ECDiffieHellman() }) {
            using var key = CreateEc(algorithm);
            var point = key.ExportRawPublicKey();
            var offCurve = point.ToArray();
            offCurve[^1] ^= 1;
            byte[] compressed = [(byte)(2 | (point[^1] & 1)), .. point.AsSpan(1, 32)];
            byte[] hybrid = [(byte)(6 | (point[^1] & 1)), .. point.AsSpan(1)];

            foreach (var bad in new[] { [], point[..^1], [.. point, 0], offCurve, compressed, hybrid }) {
                await Assert.That(() => algorithm.ImportRawPublicKey(bad)).Throws<CryptographicException>();
            }
        }
    }


    [Test]
    public async Task RsaKey_ReportsItsSizeAndHasNoRawForms()
    {
        using var key = new CertificateKey(RSA.Create(3072));

        await Assert.That(key.GetKeyAlgorithm()).IsEqualTo(KeyAlgorithm.RSA(3072));
        await Assert.That(() => key.ExportRawPublicKey()).Throws<NotSupportedException>();
        await Assert.That(() => key.ExportRawPrivateKey()).Throws<NotSupportedException>();
        await Assert.That(() => KeyAlgorithm.RSA().ImportRawPublicKey([1, 2, 3])).Throws<NotSupportedException>();
    }


#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // Exercising the experimental post-quantum surface is the point here
    [Test]
    public async Task MLDsaKey_ReportsItsParameterSetAndRoundTripsItsRawPublicKey()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa87);
        using var mldsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        var expected = mldsa.ExportMLDsaPublicKey();
        var key = new CertificateKey(mldsa);

        await Assert.That(key.GetKeyAlgorithm()).IsEqualTo(KeyAlgorithm.MLDsa87);
        await Assert.That(key.ExportRawPublicKey().SequenceEqual(expected)).IsTrue();
        await Assert.That(() => key.ExportRawPrivateKey()).Throws<NotSupportedException>();

        using var imported = KeyAlgorithm.MLDsa87.ImportRawPublicKey(expected);
        await Assert.That(imported.HasPrivateKey).IsFalse();
        await Assert.That(imported.ExportRawPublicKey().SequenceEqual(expected)).IsTrue();
        await Assert.That(() => KeyAlgorithm.MLDsa87.ImportRawPublicKey(expected[..^1])).Throws<CryptographicException>();
    }
#pragma warning restore FLUENTCERT001, SYSLIB5006
#endif


    private static CertificateKey CreateEc(KeyAlgorithm algorithm)
        => algorithm.Family == KeyAlgorithmFamily.ECDsa
            ? ECDsa.Create(algorithm.Curve!.Value)
            : ECDiffieHellman.Create(algorithm.Curve!.Value);
}
