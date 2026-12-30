using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

public class CertificateKeyImportTests
{
    private const string Password = "correct horse battery staple";

    private static readonly PbeParameters Pbe = new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);


    public static IEnumerable<KeyAlgorithmFamily> GetClassicalFamilies()
    {
        yield return KeyAlgorithmFamily.Rsa;
#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
        yield return KeyAlgorithmFamily.Dsa;
#pragma warning restore CS0618
        yield return KeyAlgorithmFamily.ECDsa;
        yield return KeyAlgorithmFamily.ECDiffieHellman;
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task ImportPkcs8PrivateKey_RoundTrips(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);
        var der = original.ExportPkcs8PrivateKey();

        using var imported = CertificateKey.ImportPkcs8PrivateKey(der, family);

        await AssertSamePrivateKey(imported, original, family);
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task ImportEncryptedPkcs8PrivateKey_RoundTrips(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);
        var pem = original.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        var der = Convert.FromBase64String(pem[pem.IndexOf('\n')..pem.LastIndexOf("-----END", StringComparison.Ordinal)]);

        using var imported = CertificateKey.ImportEncryptedPkcs8PrivateKey(Password, der, family);

        await AssertSamePrivateKey(imported, original, family);
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task ImportSubjectPublicKeyInfo_RoundTrips(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);

        using var imported = CertificateKey.ImportSubjectPublicKeyInfo(original.ExportSubjectPublicKeyInfo(), family);

        await AssertSamePublicKey(imported, original, family);
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task ImportFromPem_RoundTripsPrivateAndPublicKeys(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);
        var publicPem = PemEncoding.WriteString("PUBLIC KEY", original.ExportSubjectPublicKeyInfo());

        using var privateKey = CertificateKey.ImportFromPem(original.ExportPkcs8PrivateKeyPem(), family);
        using var publicKey = CertificateKey.ImportFromPem(publicPem, family);

        await AssertSamePrivateKey(privateKey, original, family);
        await AssertSamePublicKey(publicKey, original, family);
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task ImportFromEncryptedPem_RoundTrips(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);

        using var imported = CertificateKey.ImportFromEncryptedPem(
            original.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe), Password, family);

        await AssertSamePrivateKey(imported, original, family);
    }


    [Test]
    public async Task ImportFromPem_ReadsTheOlderRsaAndEcLabels()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create();

        using var rsaPrivate = CertificateKey.ImportFromPem(PemEncoding.WriteString("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey()));
        using var rsaPublic = CertificateKey.ImportFromPem(PemEncoding.WriteString("RSA PUBLIC KEY", rsa.ExportRSAPublicKey()));
        using var ec = CertificateKey.ImportFromPem(PemEncoding.WriteString("EC PRIVATE KEY", ecdsa.ExportECPrivateKey()));
        using var ecdh = CertificateKey.ImportFromPem(
            PemEncoding.WriteString("EC PRIVATE KEY", ecdsa.ExportECPrivateKey()), KeyAlgorithmFamily.ECDiffieHellman);

        await Assert.That(rsaPrivate.ExportPkcs8PrivateKey()).IsEquivalentTo(rsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        await Assert.That(rsaPrivate.HasPrivateKey).IsTrue();
        await Assert.That(rsaPublic.ExportSubjectPublicKeyInfo()).IsEquivalentTo(rsa.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
        await Assert.That(rsaPublic.HasPrivateKey).IsFalse();
        await Assert.That(ec.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(ec.ExportSubjectPublicKeyInfo()).IsEquivalentTo(ecdsa.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
        await Assert.That(ecdh.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
    }


    [Test]
    public async Task EcKey_ImportsAsEcdsaByDefaultAndAsEcdhWhenAsked()
    {
        using var ecdsa = ECDsa.Create();
        var der = ecdsa.ExportPkcs8PrivateKey();

        using var byDefault = CertificateKey.ImportPkcs8PrivateKey(der);
        using var asked = CertificateKey.ImportPkcs8PrivateKey(der, KeyAlgorithmFamily.ECDiffieHellman);

        await Assert.That(byDefault.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(asked.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
    }


    [Test]
    public async Task ImportFromPem_IgnoresOtherBlocks()
    {
        using var rsa = RSA.Create(2048);
        var pem = PemEncoding.WriteString("CERTIFICATE", [1, 2, 3]) + "\n" + rsa.ExportPkcs8PrivateKeyPem()
            + "\n" + PemEncoding.WriteString("EC PARAMETERS", [1, 2, 3]);

        using var imported = CertificateKey.ImportFromPem(pem);

        await Assert.That(imported.Family).IsEqualTo(KeyAlgorithmFamily.Rsa);
    }


    [Test]
    public async Task ImportFromPem_WithSeveralKeys_NeedsAFamilyThatPicksOne()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create();
        var pem = rsa.ExportPkcs8PrivateKeyPem() + "\n" + ecdsa.ExportPkcs8PrivateKeyPem();

        using var picked = CertificateKey.ImportFromPem(pem, KeyAlgorithmFamily.ECDsa);

        await Assert.That(picked.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(() => CertificateKey.ImportFromPem(pem)).ThrowsExactly<ArgumentException>();
    }


    [Test]
    public async Task ImportFromPem_PrivateAndPublicPair_Throws()
    {
        using var ecdsa = ECDsa.Create();
        var pem = ecdsa.ExportPkcs8PrivateKeyPem() + "\n" + ecdsa.ExportSubjectPublicKeyInfoPem();

        await Assert.That(() => CertificateKey.ImportFromPem(pem)).ThrowsExactly<ArgumentException>();
        await Assert.That(() => CertificateKey.ImportFromPem(pem, KeyAlgorithmFamily.ECDsa)).ThrowsExactly<ArgumentException>();
    }


    [Test]
    public async Task Import_WithNoMatchingKey_Throws()
    {
        using var rsa = RSA.Create(2048);

        await Assert.That(() => CertificateKey.ImportFromPem("not a key")).ThrowsExactly<ArgumentException>();
        await Assert.That(() => CertificateKey.ImportFromPem(rsa.ExportPkcs8PrivateKeyPem(), KeyAlgorithmFamily.ECDsa)).ThrowsExactly<ArgumentException>();
        await Assert.That(() => CertificateKey.ImportFromEncryptedPem(rsa.ExportPkcs8PrivateKeyPem(), Password)).ThrowsExactly<ArgumentException>();
        await Assert.That(() => CertificateKey.ImportPkcs8PrivateKey(rsa.ExportPkcs8PrivateKey(), KeyAlgorithmFamily.ECDsa)).ThrowsExactly<ArgumentException>();
        await Assert.That(() => CertificateKey.ImportSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), KeyAlgorithmFamily.ECDsa)).ThrowsExactly<ArgumentException>();
    }


    [Test]
    public async Task Import_WithTheWrongPassword_Throws()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        var der = rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        await Assert.That(() => CertificateKey.ImportFromEncryptedPem(pem, "wrong")).Throws<CryptographicException>();
        await Assert.That(() => CertificateKey.ImportEncryptedPkcs8PrivateKey("wrong", der)).Throws<CryptographicException>();
    }


    [Test]
    public async Task Import_WithTrailingBytes_Throws()
    {
        using var rsa = RSA.Create(2048);
        byte[] pkcs8 = [.. rsa.ExportPkcs8PrivateKey(), 0];
        byte[] encrypted = [.. rsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe), 0];
        byte[] spki = [.. rsa.ExportSubjectPublicKeyInfo(), 0];
        var pkcs1 = PemEncoding.WriteString("RSA PRIVATE KEY", [.. rsa.ExportRSAPrivateKey(), 0]);

        await Assert.That(() => CertificateKey.ImportPkcs8PrivateKey(pkcs8)).Throws<CryptographicException>();
        await Assert.That(() => CertificateKey.ImportEncryptedPkcs8PrivateKey(Password, encrypted)).Throws<CryptographicException>();
        await Assert.That(() => CertificateKey.ImportSubjectPublicKeyInfo(spki)).Throws<CryptographicException>();
        await Assert.That(() => CertificateKey.ImportFromPem(pkcs1)).Throws<CryptographicException>();
    }


    [Test]
    public async Task Import_MalformedKey_Throws()
    {
        var pem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3]);

        await Assert.That(() => CertificateKey.ImportFromPem(pem)).Throws<CryptographicException>();
        await Assert.That(() => CertificateKey.ImportSubjectPublicKeyInfo(new byte[] { 1, 2, 3 })).Throws<CryptographicException>();
    }


    [Test]
    public async Task Import_UnrecognisedAlgorithm_ThrowsNotSupported()
    {
        //An Ed25519 PKCS#8 key from RFC 8410 s10.3
        var der = Convert.FromBase64String("MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC");

        await Assert.That(() => CertificateKey.ImportPkcs8PrivateKey(der)).ThrowsExactly<NotSupportedException>();
    }


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task WrappedKey_HasPrivateKeyOnlyWhenItHoldsOne(KeyAlgorithmFamily family)
    {
        using var privateKey = CreateKey(family);
        using var publicKey = CertificateKey.ImportSubjectPublicKeyInfo(privateKey.ExportSubjectPublicKeyInfo(), family);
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
        using var publicKey = CertificateKey.ImportSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo());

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


    /// <summary>A disposed key can answer only if asking does not touch it.</summary>
    [Test]
    [MethodDataSource(nameof(GetPostQuantumSets))]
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


    [Test]
    [MethodDataSource(nameof(GetClassicalFamilies))]
    public async Task PublicKey_RefusesPrivateExportsAndCertificates(KeyAlgorithmFamily family)
    {
        using var original = CreateKey(family);
        using var publicKey = CertificateKey.ImportSubjectPublicKeyInfo(original.ExportSubjectPublicKeyInfo(), family);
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
        await Assert.That(() => publicKey.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe)).Throws<CryptographicException>();
        await Assert.That(() => publicKey.CopyToCertificate(cert)).Throws<CryptographicException>();
    }


    /// <summary>A block this library cannot load on every runtime must not stand in the way of one it can.</summary>
    [Test]
    public async Task ImportFromPem_WithAFamily_SkipsAKeyOfAnotherWithoutLoadingIt()
    {
        using var ecdsa = ECDsa.Create();
        var pem = PemEncoding.WriteString("PUBLIC KEY", MLDsaStub) + "\n" + ecdsa.ExportPkcs8PrivateKeyPem();

        using var imported = CertificateKey.ImportFromPem(pem, KeyAlgorithmFamily.ECDsa);

        await Assert.That(imported.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
    }


#if !NET10_0_OR_GREATER
    [Test]
    public async Task Import_PostQuantumKeyBeforeNet10_ThrowsNotSupported()
    {
        await Assert.That(() => CertificateKey.ImportSubjectPublicKeyInfo(MLDsaStub)).Throws<NotSupportedException>();
    }
#endif


    /// <summary>A SubjectPublicKeyInfo naming ML-DSA-65 around an empty key: enough to be recognised, not loaded.</summary>
    private static readonly byte[] MLDsaStub = Convert.FromHexString("3010300B0609608648016503040312030100");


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


    [Test]
    [MethodDataSource(nameof(GetPostQuantumSets))]
    public async Task PostQuantumKey_RoundTripsThroughEveryImport(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = CreatePostQuantumKey(algorithm);

        await AssertRoundTripsThroughEveryImport(original, algorithm.Family);
    }


    [Test]
    public async Task ImportFromEncryptedPem_PicksEitherOfAnEcdsaAndAnMLDsaKey()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa87);

        using var ecdsa = CreateKey(KeyAlgorithmFamily.ECDsa);
        using var mldsa = CreatePostQuantumKey(KeyAlgorithm.MLDsa87);
        var pem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe) + "\n" + mldsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        using var first = CertificateKey.ImportFromEncryptedPem(pem, Password, KeyAlgorithmFamily.ECDsa);
        using var second = CertificateKey.ImportFromEncryptedPem(pem, Password, KeyAlgorithmFamily.MLDsa);

        await AssertSamePrivateKey(first, ecdsa, KeyAlgorithmFamily.ECDsa);
        await AssertSamePrivateKey(second, mldsa, KeyAlgorithmFamily.MLDsa);
        await Assert.That(() => CertificateKey.ImportFromEncryptedPem(pem, Password)).ThrowsExactly<ArgumentException>();
    }


#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
    [Test]
    public async Task CompositeKey_RoundTripsThroughEveryImport()
    {
        //Not the algorithm gate: that asks whether a certificate can be signed, which no platform can yet
        Skip.Unless(
            CompositeMLDsa.IsSupported && CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384),
            "Composite ML-DSA keys are not available on this platform");

        using var original = new CertificateKey(CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384));

        await AssertRoundTripsThroughEveryImport(original, KeyAlgorithmFamily.CompositeMLDsa);

        using var publicKey = CertificateKey.ImportSubjectPublicKeyInfo(original.ExportSubjectPublicKeyInfo());
        using var wrappedPublic = new CertificateKey(publicKey.AsCompositeMLDsa!);
        await Assert.That(wrappedPublic.HasPrivateKey).IsFalse();
    }


    [Test]
    [MethodDataSource(nameof(GetPostQuantumSets))]
    public async Task WrappedPostQuantumKey_HasPrivateKeyOnlyWhenItHoldsOne(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = CreatePostQuantumKey(algorithm);
        using var publicKey = CertificateKey.ImportSubjectPublicKeyInfo(original.ExportSubjectPublicKeyInfo());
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
#pragma warning restore SYSLIB5006
#endif


    private static CertificateKey CreatePostQuantumKey(KeyAlgorithm algorithm)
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


    private static async Task AssertRoundTripsThroughEveryImport(CertificateKey original, KeyAlgorithmFamily family)
    {
        var spki = original.ExportSubjectPublicKeyInfo();
        var encryptedPem = original.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        var encrypted = Convert.FromBase64String(
            encryptedPem[encryptedPem.IndexOf('\n')..encryptedPem.LastIndexOf("-----END", StringComparison.Ordinal)]);

        //No family is given, so each has to be read from the key itself
        using var fromDer = CertificateKey.ImportPkcs8PrivateKey(original.ExportPkcs8PrivateKey());
        using var fromEncryptedDer = CertificateKey.ImportEncryptedPkcs8PrivateKey(Password, encrypted);
        using var fromSpki = CertificateKey.ImportSubjectPublicKeyInfo(spki);
        using var fromPem = CertificateKey.ImportFromPem(original.ExportPkcs8PrivateKeyPem());
        using var fromPublicPem = CertificateKey.ImportFromPem(PemEncoding.WriteString("PUBLIC KEY", spki));
        using var fromEncryptedPem = CertificateKey.ImportFromEncryptedPem(encryptedPem, Password);

        await AssertSamePrivateKey(fromDer, original, family);
        await AssertSamePrivateKey(fromEncryptedDer, original, family);
        await AssertSamePrivateKey(fromPem, original, family);
        await AssertSamePrivateKey(fromEncryptedPem, original, family);
        await AssertSamePublicKey(fromSpki, original, family);
        await AssertSamePublicKey(fromPublicPem, original, family);
    }

#pragma warning restore FLUENTCERT001


    private static CertificateKey CreateKey(KeyAlgorithmFamily family)
        => family switch {
            KeyAlgorithmFamily.Rsa => RSA.Create(2048),
#pragma warning disable CS0618 // DSA is obsolete, but CertificateKey still wraps it
            KeyAlgorithmFamily.Dsa => DSA.Create(2048),
#pragma warning restore CS0618
            KeyAlgorithmFamily.ECDsa => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            KeyAlgorithmFamily.ECDiffieHellman => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384),
            _ => throw new ArgumentOutOfRangeException(nameof(family))
        };


    private static async Task AssertSamePrivateKey(CertificateKey imported, CertificateKey original, KeyAlgorithmFamily family)
    {
        await AssertSamePublicKey(imported, original, family, hasPrivateKey: true);
        await Assert.That(imported.ExportPkcs8PrivateKey()).IsEquivalentTo(original.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
    }


    private static async Task AssertSamePublicKey(CertificateKey imported, CertificateKey original, KeyAlgorithmFamily family, bool hasPrivateKey = false)
    {
        await Assert.That(imported.Family).IsEqualTo(family);
        await Assert.That(imported.HasPrivateKey).IsEqualTo(hasPrivateKey);
        await Assert.That(imported.ExportSubjectPublicKeyInfo()).IsEquivalentTo(original.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
    }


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
