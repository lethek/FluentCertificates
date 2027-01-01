using System.Formats.Asn1;
using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using TUnit.Assertions.Enums;

using static FluentCertificates.TestTools;

namespace FluentCertificates;

public class CertificateFinderKeyTests
{
    private const string Password = TestKeys.Password;


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task LoadKey_ReadsEveryFormat(KeyAlgorithmFamily family)
    {
        using var original = TestKeys.CreateKey(family);

        await AssertLoadsFromEveryFormat(original, family, family);
    }


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task LoadKey_ReadsAnExportedPublicKeyPem(KeyAlgorithmFamily family)
    {
        using var original = TestKeys.CreateKey(family);

        await AssertPublicKeyPemRoundTrips(original, family);
    }


    [Test]
    public async Task LoadKey_ReadsTheTraditionalRsaAndEcFormats()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create();

        using var rsaPrivate = Load(rsa.ExportRSAPrivateKeyPem());
        using var rsaPublic = Load(rsa.ExportRSAPublicKeyPem());
        using var ec = Load(ecdsa.ExportECPrivateKeyPem());
        using var ecdh = Load(ecdsa.ExportECPrivateKeyPem(), family: KeyAlgorithmFamily.ECDiffieHellman);

        await Assert.That(rsaPrivate.ExportPkcs8PrivateKey()).IsEquivalentTo(rsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        await Assert.That(rsaPrivate.HasPrivateKey).IsTrue();
        await Assert.That(rsaPublic.ExportSubjectPublicKeyInfo()).IsEquivalentTo(rsa.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
        await Assert.That(rsaPublic.HasPrivateKey).IsFalse();
        await Assert.That(ec.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(ec.ExportSubjectPublicKeyInfo()).IsEquivalentTo(ecdsa.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
        await Assert.That(ecdh.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
    }


    [Test]
    public async Task LoadKey_ReadsAnEllipticCurveKeyAsEcdsaUnlessAsked()
    {
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder().AddData(ecdsa.ExportPkcs8PrivateKey());

        using var byDefault = finder.LoadKey();
        using var asked = finder.LoadKey(KeyAlgorithmFamily.ECDiffieHellman);

        await Assert.That(byDefault.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(asked.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
    }


#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task LoadKey_ReadsAPostQuantumKeyFromEveryFormat(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = TestKeys.CreatePostQuantumKey(algorithm);

        //No family is asked for, so it has to be read from the key itself
        await AssertLoadsFromEveryFormat(original, algorithm.Family, null);
    }


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task ExportEncryptedPem_WithNoParameters_UsesTheLibraryDefaults(KeyAlgorithmFamily family)
    {
        using var original = TestKeys.CreateKey(family);

        await AssertEncryptsWithTheDefaults(original, family, Password);
    }


    [Test]
    public async Task ExportEncryptedPem_WithAnEmptyPassword_StillEncrypts()
    {
        using var original = TestKeys.CreateKey(KeyAlgorithmFamily.ECDsa);

        await AssertEncryptsWithTheDefaults(original, KeyAlgorithmFamily.ECDsa, "");
    }


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task ExportEncryptedPem_OfAPostQuantumKey_UsesTheLibraryDefaults(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = TestKeys.CreatePostQuantumKey(algorithm);

        await AssertEncryptsWithTheDefaults(original, algorithm.Family, Password);
    }


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task LoadKey_ReadsAnExportedPostQuantumPublicKeyPem(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var original = TestKeys.CreatePostQuantumKey(algorithm);

        await AssertPublicKeyPemRoundTrips(original, algorithm.Family);
    }


#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
    [Test]
    public async Task ExportEncryptedPem_OfACompositeKey_UsesTheLibraryDefaults()
    {
        //Not the algorithm gate, for the reason given on LoadKey_ReadsACompositeKeyFromEveryFormat
        Skip.Unless(
            CompositeMLDsa.IsSupported && CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384),
            "Composite ML-DSA keys are not available on this platform");

        using var original = new CertificateKey(CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384));

        await AssertEncryptsWithTheDefaults(original, KeyAlgorithmFamily.CompositeMLDsa, Password);
    }


    [Test]
    public async Task LoadKey_ReadsACompositeKeyFromEveryFormat()
    {
        //Not the algorithm gate: that asks whether a certificate can be signed, which no platform can yet
        Skip.Unless(
            CompositeMLDsa.IsSupported && CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384),
            "Composite ML-DSA keys are not available on this platform");

        using var original = new CertificateKey(CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384));

        await AssertLoadsFromEveryFormat(original, KeyAlgorithmFamily.CompositeMLDsa, null);

        await AssertPublicKeyPemRoundTrips(original, KeyAlgorithmFamily.CompositeMLDsa);

        using var publicKey = new CertificateFinder().AddData(original.ExportSubjectPublicKeyInfo()).LoadKey();
        using var wrappedPublic = new CertificateKey(publicKey.AsCompositeMLDsa!);
        await Assert.That(wrappedPublic.HasPrivateKey).IsFalse();
    }
#pragma warning restore SYSLIB5006
#endif
#pragma warning restore FLUENTCERT001


    [Test]
    public async Task LoadKey_WithBothHalvesOfOneKey_ReturnsThePrivateKey()
    {
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder()
            .AddPem(ecdsa.ExportSubjectPublicKeyInfoPem())
            .AddData(ecdsa.ExportPkcs8PrivateKey());

        using var key = finder.LoadKey();
        using var ecdh = finder.LoadKey(KeyAlgorithmFamily.ECDiffieHellman);
        using var privateKey = finder.LoadPrivateKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
        await Assert.That(key.ExportPkcs8PrivateKey()).IsEquivalentTo(ecdsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        await Assert.That(ecdh.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
        await Assert.That(ecdh.HasPrivateKey).IsTrue();
        await Assert.That(privateKey.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task LoadKey_WithTheSameKeyTwice_ReturnsIt()
    {
        using var rsa = RSA.Create(2048);

        using var key = new CertificateFinder()
            .AddData(rsa.ExportPkcs8PrivateKey())
            .AddPem(rsa.ExportRSAPrivateKeyPem())
            .LoadKey();

        await Assert.That(key.ExportPkcs8PrivateKey()).IsEquivalentTo(rsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task LoadKey_WithKeysOfTheSameFamilyThatDoNotBelongTogether_ListsThem()
    {
        using var first = ECDsa.Create();
        using var second = ECDsa.Create();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["a.pem"] = new(first.ExportPkcs8PrivateKeyPem()),
            ["b.pem"] = new(second.ExportSubjectPublicKeyInfoPem())
        });
        var finder = new CertificateFinder(files).AddFile("a.pem").AddFile("b.pem");

        const string message = "Expected one key, but found several that do not belong together: ECDsa private key in a.pem, ECDsa public key in b.pem.";
        await Assert.That(() => finder.LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => finder.LoadPrivateKey()).ThrowsExactly<CryptographicException>().WithMessage(message);
    }


    [Test]
    public async Task LoadKey_WithKeysOfDifferentFamilies_NeedsAFamilyThatPicksOne()
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder().AddPem(rsa.ExportPkcs8PrivateKeyPem() + "\n" + ecdsa.ExportPkcs8PrivateKeyPem());

        using var picked = finder.LoadKey(KeyAlgorithmFamily.ECDsa);

        await Assert.That(picked.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
        await Assert.That(() => finder.LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(
            "Expected one key, but found several that do not belong together: Rsa private key in the PEM text, ECDsa private key in the PEM text.");
    }


    /// <summary>A key this library cannot load on every runtime must not stand in the way of one it can.</summary>
    [Test]
    public async Task LoadKey_WithAFamily_SkipsAKeyOfAnotherWithoutLoadingIt()
    {
        using var ecdsa = ECDsa.Create();

        using var key = Load(
            PemEncoding.WriteString("PUBLIC KEY", MLDsaStub) + "\n" + ecdsa.ExportPkcs8PrivateKeyPem(),
            family: KeyAlgorithmFamily.ECDsa);

        await Assert.That(key.Family).IsEqualTo(KeyAlgorithmFamily.ECDsa);
    }


    [Test]
    public async Task LoadKey_PassesOverEverythingThatIsNotAKey()
    {
        using var ecdsa = ECDsa.Create();
        using var cert = CreateCertificate("Example");
        var pem = PemEncoding.WriteString("EC PARAMETERS", [6, 1, 42]) + "\n" + cert.ExportCertificatePem() + "\n" + ecdsa.ExportECPrivateKeyPem();

        using var key = Load(pem);

        await Assert.That(key.ExportSubjectPublicKeyInfo()).IsEquivalentTo(ecdsa.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task LoadKey_IgnoresTheFileExtensionAndPemLabel()
    {
        using var rsa = RSA.Create(2048);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["key.crt"] = new(rsa.ExportRSAPrivateKey()),
            ["key.pfx"] = new(PemEncoding.WriteString("CERTIFICATE", rsa.ExportPkcs8PrivateKey()))
        });

        foreach (var path in files.AllFiles) {
            using var key = new CertificateFinder(files).AddFile(path).LoadPrivateKey();
            await Assert.That(key.ExportPkcs8PrivateKey()).IsEquivalentTo(rsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        }
    }


    public static IEnumerable<Func<Encoding>> GetTextEncodings()
    {
        yield return () => new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        yield return () => Encoding.UTF8;
        yield return () => Encoding.Unicode;
        yield return () => Encoding.BigEndianUnicode;
        yield return () => Encoding.UTF32;
        yield return () => new UTF32Encoding(bigEndian: true, byteOrderMark: true);
    }


    [Test]
    [MethodDataSource(nameof(GetTextEncodings))]
    public async Task LoadKey_ReadsPemTextInAnyMarkedEncoding(Encoding encoding)
    {
        using var ecdsa = ECDsa.Create();

        using var key = new CertificateFinder()
            .AddData([.. encoding.GetPreamble(), .. encoding.GetBytes(ecdsa.ExportPkcs8PrivateKeyPem())])
            .LoadKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
    }


    [Test]
    [Arguments("secret")]
    [Arguments("")]
    [Arguments(null)]
    public async Task LoadKey_FromAPfx_ReturnsAnExportableKey(string? password)
    {
        using var cert = CreateCertificate("Example");
        using var original = cert.GetPrivateKey();
        var pfx = cert.Export(X509ContentType.Pkcs12, password);

        using var key = new CertificateFinder().AddData(pfx, password).LoadPrivateKey();

        using var reimported = new CertificateFinder().AddData(key.ExportPkcs8PrivateKey()).LoadPrivateKey();

        //The private value alone, as platforms differ in what else they write into a PKCS#8
        await Assert.That(reimported.ExportRawPrivateKey()).IsEquivalentTo(original.ExportRawPrivateKey(), CollectionOrdering.Matching);
        await Assert.That(key.ExportRawPrivateKey()).IsEquivalentTo(original.ExportRawPrivateKey(), CollectionOrdering.Matching);
    }


    /// <summary>Tools disagree on how an absent password and an empty one are encoded.</summary>
    [Test]
    public async Task LoadKey_FromAPfxWithNoPassword_TreatsEmptyAndAbsentAlike()
    {
        using var cert = CreateCertificate("Example");

        using var absent = new CertificateFinder().AddData(cert.Export(X509ContentType.Pkcs12, "")).LoadKey();
        using var empty = new CertificateFinder().AddData(cert.Export(X509ContentType.Pkcs12, (string?)null), "").LoadKey();

        await Assert.That(absent.HasPrivateKey).IsTrue();
        await Assert.That(empty.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task LoadKey_GivesEachInputItsOwnPassword()
    {
        using var cert = CreateCertificate("Example");
        using var original = cert.GetPrivateKey();

        using var key = new CertificateFinder()
            .AddData(cert.Export(X509ContentType.Pkcs12, "one"), "one")
            .AddPem(original.ExportEncryptedPkcs8PrivateKeyPem("two", TestKeys.Pbe), "two")
            .LoadKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task LoadPrivateKey_WithOnlyAPublicKey_Throws()
    {
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder().AddPem(ecdsa.ExportSubjectPublicKeyInfoPem());

        await Assert.That(() => finder.LoadPrivateKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a private key, but the PEM text holds a public key.");
    }


    [Test]
    public async Task LoadKey_LeavesTheCallersBytesAloneAndCanBeRepeated()
    {
        using var rsa = RSA.Create(2048);
        var der = rsa.ExportPkcs8PrivateKey();
        var finder = new CertificateFinder().AddData(der);

        using var first = finder.LoadKey();
        using var second = finder.LoadKey();

        await Assert.That(der).IsEquivalentTo(rsa.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        await Assert.That(second.ExportPkcs8PrivateKey()).IsEquivalentTo(der, CollectionOrdering.Matching);
    }


    /// <summary>A SubjectPublicKeyInfo naming ML-DSA-65 around an empty key: enough to be recognised, not loaded.</summary>
    private static readonly byte[] MLDsaStub = Convert.FromHexString("3010300B0609608648016503040312030100");


    private static async Task AssertPublicKeyPemRoundTrips(CertificateKey original, KeyAlgorithmFamily family)
    {
        var pem = original.ExportSubjectPublicKeyInfoPem();
        using var publicKey = Load(pem, family: family);

        var fields = PemEncoding.Find(pem);
        await Assert.That(pem[fields.Label]).IsEqualTo("PUBLIC KEY");
        await Assert.That(Convert.FromBase64String(pem[fields.Base64Data])).IsEquivalentTo(original.ExportSubjectPublicKeyInfo(), CollectionOrdering.Matching);
        await Assert.That(publicKey.Family).IsEqualTo(family);
        await Assert.That(publicKey.HasPrivateKey).IsFalse();
        await Assert.That(publicKey.ExportSubjectPublicKeyInfoPem()).IsEqualTo(pem);
    }


    private static CertificateKey Load(string pem, string? password = null, KeyAlgorithmFamily? family = null)
        => new CertificateFinder().AddPem(pem, password).LoadKey(family);


    private static async Task AssertEncryptsWithTheDefaults(CertificateKey original, KeyAlgorithmFamily family, string password)
    {
        var pem = original.ExportEncryptedPkcs8PrivateKeyPem(password);
        var fields = PemEncoding.Find(pem);

        await Assert.That(pem[fields.Label]).IsEqualTo("ENCRYPTED PRIVATE KEY");

        //EncryptedPrivateKeyInfo naming PBES2, whose parameters are RFC 8018's PBKDF2 then the cipher
        var algorithm = new AsnReader(Convert.FromBase64String(pem[fields.Base64Data]), AsnEncodingRules.DER)
            .ReadSequence().ReadSequence();
        await Assert.That(algorithm.ReadObjectIdentifier()).IsEqualTo("1.2.840.113549.1.5.13");
        var pbes2 = algorithm.ReadSequence();
        var kdf = pbes2.ReadSequence();
        await Assert.That(kdf.ReadObjectIdentifier()).IsEqualTo("1.2.840.113549.1.5.12");
        var pbkdf2 = kdf.ReadSequence();
        pbkdf2.ReadOctetString();
        await Assert.That((int)pbkdf2.ReadInteger()).IsEqualTo(600_000);
        if (pbkdf2.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) {
            pbkdf2.ReadInteger();
        }
        await Assert.That(pbkdf2.ReadSequence().ReadObjectIdentifier()).IsEqualTo("1.2.840.113549.2.9"); //HMAC-SHA256
        await Assert.That(pbes2.ReadSequence().ReadObjectIdentifier()).IsEqualTo("2.16.840.1.101.3.4.1.42"); //AES-256-CBC

        using var loaded = Load(pem, password, family);
        await Assert.That(loaded.ExportPkcs8PrivateKey()).IsEquivalentTo(original.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
    }


    private static async Task AssertLoadsFromEveryFormat(CertificateKey original, KeyAlgorithmFamily family, KeyAlgorithmFamily? asked)
    {
        var finder = new CertificateFinder();
        var spki = original.ExportSubjectPublicKeyInfo();

        CertificateFinder[] privateInputs = [
            finder.AddData(original.ExportPkcs8PrivateKey()),
            finder.AddPem(original.ExportPkcs8PrivateKeyPem()),
            finder.AddData(TestKeys.ExportEncryptedPkcs8(original), Password),
            finder.AddPem(original.ExportEncryptedPkcs8PrivateKeyPem(Password, TestKeys.Pbe), Password)
        ];
        foreach (var input in privateInputs) {
            using var key = input.LoadKey(asked);
            await Assert.That(key.Family).IsEqualTo(family);
            await Assert.That(key.HasPrivateKey).IsTrue();
            await Assert.That(key.ExportPkcs8PrivateKey()).IsEquivalentTo(original.ExportPkcs8PrivateKey(), CollectionOrdering.Matching);
        }

        CertificateFinder[] publicInputs = [
            finder.AddData(spki),
            finder.AddPem(PemEncoding.WriteString("PUBLIC KEY", spki))
        ];
        foreach (var input in publicInputs) {
            using var key = input.LoadKey(asked);
            await Assert.That(key.Family).IsEqualTo(family);
            await Assert.That(key.HasPrivateKey).IsFalse();
            await Assert.That(key.ExportSubjectPublicKeyInfo()).IsEquivalentTo(spki, CollectionOrdering.Matching);
        }
    }
}
