using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>What the loader says when it cannot give the caller what was asked for.</summary>
public class CertificateLoaderErrorTests
{
    [Test]
    public async Task LoadKey_WithNoInputs_SaysHowToAddOne()
    {
        const string message = "There is nothing to load. Add an input with AddFile, AddPem or AddData first.";

        await Assert.That(() => new CertificateLoader().LoadKey()).ThrowsExactly<InvalidOperationException>().WithMessage(message);
        await Assert.That(() => new CertificateLoader().LoadPrivateKey()).ThrowsExactly<InvalidOperationException>().WithMessage(message);
    }


    [Test]
    public async Task LoadKey_WithNoKey_SaysWhatEachInputHolds()
    {
        using var issuer = new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Example CA")).Create();
        using var ecdsa = ECDsa.Create();
        var csr = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).SetKeyPair(ecdsa).CreateCertificateSigningRequest();
        var crl = new X509CrlBuilder().SetIssuer(issuer).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).SetCrlNumber(1).Create();
        var bundle = new X509Certificate2Collection(X509Certificate2.CreateFromPem(issuer.ExportCertificatePem()));
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["fullchain.pem"] = new(issuer.ExportCertificatePem() + "\n" + issuer.ExportCertificatePem()),
            ["cert.der"] = new(issuer.RawData),
            ["bundle.p7b"] = new(bundle.Export(X509ContentType.Pkcs7)!),
            ["trusted.pfx"] = new(bundle.Export(X509ContentType.Pkcs12)!),
            ["mixed.pem"] = new(csr.ToPemString() + "\n" + crl.ToPemString()),
            ["notes.txt"] = new("Nothing to see here")
        });
        (string Path, string Holds)[] cases = [
            ("fullchain.pem", "a certificate"),
            ("cert.der", "a certificate"),
            ("bundle.p7b", "a PKCS#7 bundle"),
            ("trusted.pfx", "a PFX without one"),
            ("mixed.pem", "a certificate signing request and a certificate revocation list"),
            ("notes.txt", "nothing recognisable")
        ];

        foreach (var (path, holds) in cases) {
            await Assert.That(() => new CertificateLoader(files).AddFile(path).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessage($"Expected a key, but {path} holds {holds}.");
        }
        await Assert.That(() => new CertificateLoader(files).AddFile("cert.der").AddPem("").AddPem("").AddData([]).LoadPrivateKey())
            .ThrowsExactly<CryptographicException>().WithMessage(
                "Expected a private key, but cert.der holds a certificate, the PEM text holds nothing recognisable, "
                + "the PEM text #2 holds nothing recognisable, the data holds nothing recognisable.");
    }


    [Test]
    public async Task LoadKey_WithNoKeyOfTheFamily_SaysWhichThereAre()
    {
        using var ecdsa = ECDsa.Create();
        var loader = new CertificateLoader().AddPem(ecdsa.ExportSubjectPublicKeyInfoPem());

        await Assert.That(() => loader.LoadKey(KeyAlgorithmFamily.Rsa)).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a key of the Rsa family, but found only: ECDsa public key in the PEM text.");
        await Assert.That(() => loader.LoadPrivateKey(KeyAlgorithmFamily.ECDsa)).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a private key of the ECDsa family, but found only: ECDsa public key in the PEM text.");
    }


    [Test]
    public async Task LoadKey_WithAMissingOrWrongPassword_SaysWhich()
    {
        using var cert = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).Create();
        using var key = cert.GetPrivateKey();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["key.pem"] = new(key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe)),
            ["key.der"] = new(TestKeys.ExportEncryptedPkcs8(key)),
            ["key.pfx"] = new(cert.Export(X509ContentType.Pkcs12, TestKeys.Password))
        });

        foreach (var path in new[] { "key.pem", "key.der", "key.pfx" }) {
            await Assert.That(() => new CertificateLoader(files).AddFile(path).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessage($"A password is needed to open {path}. Give it when adding the input.");
            await Assert.That(() => new CertificateLoader(files).AddFile(path, "wrong").LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessageMatching($"Could not open {path} with the password given.*");
        }
    }


    [Test]
    public async Task LoadKey_InOpenSslsOldEncryptedFormat_SaysHowToConvertIt()
    {
        const string pem = """
            -----BEGIN EC PRIVATE KEY-----
            Proc-Type: 4,ENCRYPTED
            DEK-Info: AES-128-CBC,BA0E5A637BE389F81D9657E1203A4246

            tHIj5JP+/1GOrIYkC9VhGa1Zg7mAtP/CxzM1CYpvFLRKHtL4JWZqzjZiha6gXD29
            vsEGgkEvTI327sLCtIO4R+DwCWmtlO0OtSWqKtTFRW1X6eH7VC5bcAzI1Ro8fHqg
            PclVKPt6kAcPJC4CPT9rnWnvqUiyk1oXLx08Wa5RnK4=
            -----END EC PRIVATE KEY-----
            """;
        using var cert = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).Create();
        var loader = new CertificateLoader().AddPem(pem + "\n" + cert.ExportCertificatePem(), "secret");

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(
            "The key in the PEM text is encrypted in OpenSSL's old format, which .NET cannot read. "
            + "Convert it with: openssl pkcs8 -topk8 -in old.key -out new.key");
    }


    [Test]
    [Arguments("PRIVATE KEY")]
    [Arguments("OPENSSH PRIVATE KEY")]
    public async Task LoadKey_WithAPrivateKeyItCannotRecognise_DoesNotSettleForThePublicOne(string label)
    {
        using var ecdsa = ECDsa.Create();
        var loader = new CertificateLoader().AddPem(PemEncoding.WriteString(label, [1, 2, 3]) + "\n" + ecdsa.ExportSubjectPublicKeyInfoPem());

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage($"The {label} block in the PEM text is not in a format that can be read.");
    }


    [Test]
    public async Task LoadKey_WithADamagedKey_NamesTheInput()
    {
        using var rsa = RSA.Create(2048);
        string[] blocks = [
            PemEncoding.WriteString("PRIVATE KEY", [.. rsa.ExportPkcs8PrivateKey(), 0]),
            PemEncoding.WriteString("PUBLIC KEY", [.. rsa.ExportSubjectPublicKeyInfo(), 0]),
            PemEncoding.WriteString("RSA PRIVATE KEY", [.. rsa.ExportRSAPrivateKey(), 0])
        ];

        foreach (var pem in blocks) {
            await Assert.That(() => new CertificateLoader().AddPem(pem).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessageMatching("Could not read the * in the PEM text: The key is followed by unexpected data.");
        }
        await Assert.That(() => new CertificateLoader().AddData([.. rsa.ExportPkcs8PrivateKey(), 0]).LoadKey())
            .ThrowsExactly<CryptographicException>();
    }


    [Test]
    public async Task LoadKey_OfAnUnsupportedAlgorithm_NamesTheInputAndTheAlgorithm()
    {
        //An Ed25519 PKCS#8 key from RFC 8410 s10.3
        var der = Convert.FromBase64String("MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC");

        await Assert.That(() => new CertificateLoader().AddData(der).LoadKey()).ThrowsExactly<NotSupportedException>()
            .WithMessage("Could not read the 1.3.101.112 private key in the data: Unsupported key algorithm: 1.3.101.112");
    }


#if !NET10_0_OR_GREATER
    [Test]
    public async Task LoadKey_OfAPostQuantumKeyBeforeNet10_ThrowsPlatformNotSupported()
    {
        //A SubjectPublicKeyInfo naming ML-DSA-65 around an empty key: enough to be recognised, not loaded
        var der = Convert.FromHexString("3010300B0609608648016503040312030100");

        await Assert.That(() => new CertificateLoader().AddData(der).LoadKey()).ThrowsExactly<PlatformNotSupportedException>()
            .WithMessage("Could not read the MLDsa public key in the data: MLDsa keys require .NET 10 or later.");
    }
#endif


    [Test]
    public async Task LoadKey_WithADamagedPrivateKeyBesideItsPublicKey_RefusesToPassItOver()
    {
        using var ecdsa = ECDsa.Create();
        var loader = new CertificateLoader().AddPem(ecdsa.ExportSubjectPublicKeyInfoPem() + "\n-----BEGIN PRIVATE KEY-----\nMIIB");

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("The PRIVATE KEY block in the PEM text is damaged.");
    }


    [Test]
    public async Task AddFile_ReadsNothingUntilALoadMethodRuns()
    {
        using var ecdsa = ECDsa.Create();
        var files = new MockFileSystem();
        var loader = new CertificateLoader(files).AddFile("later.pem");

        await Assert.That(() => loader.LoadKey()).Throws<FileNotFoundException>();
        files.AddFile("later.pem", new(ecdsa.ExportPkcs8PrivateKeyPem()));
        using var key = loader.LoadKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task Inputs_WhenNull_AreRefused()
    {
        var loader = new CertificateLoader();

        await Assert.That(() => loader.AddFile(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => loader.AddPem(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => loader.AddData(null!)).ThrowsExactly<ArgumentNullException>();
    }


    [Test]
    public async Task ToString_LeavesPasswordsOut()
    {
        var loader = new CertificateLoader().AddFile("a", "secret").AddPem("b", "secret").AddData([], "secret");

        await Assert.That(loader.ToString()).DoesNotContain("secret");
    }
}
