using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>How a <see cref="CertificateKey"/> tells whether it holds a private key, and what one without refuses.</summary>
public class CertificateKeyPrivateHalfTests
{
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task WrappedKey_HasPrivateKeyOnlyWhenItHoldsOne(KeyAlgorithmFamily family)
    {
        using var privateKey = TestKeys.CreateKey(family);
        using var publicKey = LoadPublicKey(privateKey.ExportSubjectPublicKeyInfo(), family);
        //Re-wrapping drops what the import knew, leaving only the key to ask
        var wrappedPublic = new CertificateKey(publicKey.AsAsymmetricAlgorithm!);

        await Assert.That(privateKey.HasPrivateKey).IsTrue();
        await Assert.That(wrappedPublic.HasPrivateKey).IsFalse();
        await Assert.That(wrappedPublic.CanSign).IsFalse();
    }


    [Test]
    public async Task WrappedNonExportableKey_HasPrivateKey()
    {
        using var rsa = new NonExportableRsa();
        using var key = new CertificateKey(rsa);

        await Assert.That(key.HasPrivateKey).IsTrue();
        await Assert.That(key.CanSign).IsTrue();
    }


    [Test]
    public async Task PublicKeyPair_WithASignatureGenerator_StillCreatesASigningRequest()
    {
        using var rsa = RSA.Create(2048);
        using var publicKey = LoadPublicKey(rsa.ExportSubjectPublicKeyInfo());

        var csr = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("Signed elsewhere"))
            .SetKeyPair(publicKey)
            .SetSignatureGenerator(X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1))
            .CreateCertificateSigningRequest();

        await Assert.That(csr.RawData).IsNotEmpty();
    }


    [Test]
    public async Task WrappedKeyThatSignsOnlyLongerHashes_HasPrivateKey()
    {
        using var rsa = new NonExportableRsa(HashAlgorithmName.SHA512);
        using var key = new CertificateKey(rsa);

        await Assert.That(key.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task WrappedKeyThatFailsOnce_IsAskedAgain()
    {
        using var rsa = new NonExportableRsa { IsLocked = true };
        using var key = new CertificateKey(rsa);

        await Assert.That(key.HasPrivateKey).IsFalse();
        rsa.IsLocked = false;
        await Assert.That(key.HasPrivateKey).IsTrue();
    }


#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here
    /// <summary>A disposed key can answer only if asking does not touch it.</summary>
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task HasPrivateKey_OfAPostQuantumKeyFromACertificate_DoesNotUseTheKey(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var issuer = new CertificateBuilder()
            .SetUsage(CertificateUsage.CA)
            .SetSubject(x => x.SetCommonName("Post-quantum CA"))
            .Create();
        using var cert = new CertificateBuilder()
            .SetIssuer(issuer)
            .SetKeyAlgorithm(algorithm)
            .SetSubject(x => x.SetCommonName("Post-quantum"))
            .Create();

        var key = cert.GetPrivateKey();
        key.Dispose();

        await Assert.That(key.HasPrivateKey).IsTrue();
    }
#pragma warning restore FLUENTCERT001


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task PublicKey_RefusesPrivateExportsAndCertificates(KeyAlgorithmFamily family)
    {
        using var original = TestKeys.CreateKey(family);
        using var publicKey = LoadPublicKey(original.ExportSubjectPublicKeyInfo(), family);
        using var issuer = new CertificateBuilder()
            .SetUsage(CertificateUsage.CA)
            .SetSubject(x => x.SetCommonName("Public key CA"))
            .Create();
        //Certifies the very key, so that a mismatch cannot be what refuses it
        using var cert = new CertificateBuilder()
            .SetIssuer(issuer)
            .SetPublicKey(new PublicKey(original.AsAsymmetricAlgorithm!))
            .SetSubject(x => x.SetCommonName("Public key"))
            .Create();

        await Assert.That(publicKey.HasPrivateKey).IsFalse();
        await Assert.That(publicKey.CanSign).IsFalse();
        await Assert.That(() => publicKey.ExportPkcs8PrivateKey()).Throws<CryptographicException>();
        await Assert.That(() => publicKey.ExportPkcs8PrivateKeyPem()).Throws<CryptographicException>();
        await Assert.That(() => publicKey.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe)).Throws<CryptographicException>();
        await Assert.That(() => publicKey.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password)).Throws<CryptographicException>();
        await Assert.That(() => publicKey.CopyToCertificate(cert)).Throws<CryptographicException>();
    }


#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task WrappedPostQuantumKey_HasPrivateKeyOnlyWhenItHoldsOne(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = TestKeys.CreatePostQuantumKey(algorithm);
        using var publicKey = LoadPublicKey(original.ExportSubjectPublicKeyInfo());
        var wrappedPrivate = Rewrap(original);
        var wrappedPublic = Rewrap(publicKey);

        await Assert.That(wrappedPrivate.HasPrivateKey).IsTrue();
        await Assert.That(wrappedPublic.HasPrivateKey).IsFalse();
        await Assert.That(wrappedPublic.CanSign).IsFalse();
    }


    private static CertificateKey Rewrap(CertificateKey key)
        => key.Family switch {
            KeyAlgorithmFamily.MLDsa => new CertificateKey(key.AsMLDsa!),
            KeyAlgorithmFamily.SlhDsa => new CertificateKey(key.AsSlhDsa!),
            _ => new CertificateKey(key.AsMLKem!)
        };
#pragma warning restore FLUENTCERT001, SYSLIB5006
#endif


    private static CertificateKey LoadPublicKey(byte[] der, KeyAlgorithmFamily? family = null)
        => new CertificateFinder().AddData(der).LoadKey(family);


    /// <summary>Stands in for a hardware or provider key: it signs, but never gives up its private half.</summary>
    private sealed class NonExportableRsa(HashAlgorithmName? onlyHash = null) : RSA
    {
        private readonly RSA _inner = RSA.Create(2048);

        /// <summary>Stands in for a cancelled PIN prompt or an absent token.</summary>
        public bool IsLocked { get; set; }

        public override RSAParameters ExportParameters(bool includePrivateParameters)
            => includePrivateParameters ? throw new CryptographicException("Not exportable") : _inner.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters)
            => throw new NotSupportedException();

        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
            => IsLocked || (onlyHash != null && hashAlgorithm != onlyHash)
                ? throw new CryptographicException("Refused")
                : _inner.SignHash(hash, hashAlgorithm, padding);

        protected override void Dispose(bool disposing)
        {
            _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
