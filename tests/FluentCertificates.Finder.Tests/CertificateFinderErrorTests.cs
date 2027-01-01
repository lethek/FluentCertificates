using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>What the finder says when it cannot give the caller what was asked for.</summary>
public class CertificateFinderErrorTests
{
    [Test]
    public async Task LoadKey_WithNoInputs_SaysHowToAddOne()
    {
        const string message = "There is nothing to load. Add a source first, with a method such as AddFile, AddDirectory or AddStore.";

        await Assert.That(() => new CertificateFinder().LoadKey()).ThrowsExactly<InvalidOperationException>().WithMessage(message);
        await Assert.That(() => new CertificateFinder().LoadPrivateKey()).ThrowsExactly<InvalidOperationException>().WithMessage(message);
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
            await Assert.That(() => new CertificateFinder(files).AddFile(path).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessage($"Expected a key, but {path} holds {holds}.");
        }
        await Assert.That(() => new CertificateFinder(files).AddFile("cert.der").AddPem("").AddPem("\n").AddData([]).LoadPrivateKey())
            .ThrowsExactly<CryptographicException>().WithMessage(
                "Expected a private key, but cert.der holds a certificate, the PEM text holds nothing recognisable, "
                + "the PEM text #2 holds nothing recognisable, the data holds nothing recognisable.");
    }


    [Test]
    [MethodDataSource(typeof(CertificateFinderAsyncTests), nameof(CertificateFinderAsyncTests.GetLoads))]
    public async Task Load_WithAnInputInWhichNothingIsRecognised_RefusesToPassItOver(LoadMethodPair load)
    {
        using var cert = new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Example")).Create();
        using var key = cert.GetPrivateKey();
        var der = key.ExportPkcs8PrivateKey();
        var csr = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).SetKeyPair(key).CreateCertificateSigningRequest();
        var crl = new X509CrlBuilder().SetIssuer(cert).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).SetCrlNumber(1).Create();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["everything.pem"] = new(string.Join("\n", cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem(), csr.ToPemString(), crl.ToPemString())),
            ["cut-short-key.der"] = new(der[..^1]),
            ["cut-short-cert.der"] = new(cert.RawData[..^1]),
            ["joined-to-rubbish.der"] = new([.. der, 1, 2, 3]),
            ["empty.pem"] = new(""),
            ["putty.ppk"] = new("PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\n"),
            ["integer.der"] = new([2, 1, 5])
        });
        var complete = new CertificateFinder(files).AddFile("everything.pem");
        (string Path, string Holds)[] cases = [
            ("cut-short-key.der", "nothing recognisable"),
            ("cut-short-cert.der", "nothing recognisable"),
            ("joined-to-rubbish.der", "nothing recognisable"),
            ("empty.pem", "nothing recognisable"),
            ("putty.ppk", "nothing recognisable"),
            ("integer.der", "binary data that is not recognised")
        ];

        await Assert.That(() => load.Run(complete)).ThrowsNothing();
        foreach (var (path, holds) in cases) {
            await Assert.That(() => load.Run(complete.AddFile(path))).ThrowsExactly<CryptographicException>()
                .WithMessage($"Could not read {path}, which holds {holds}.");
        }
    }


    /// <summary>The unreadable input may be the key that would have settled the choice, or the one of the family asked for.</summary>
    [Test]
    public async Task Load_WithAnInputInWhichNothingIsRecognised_ReportsItAheadOfOtherMistakes()
    {
        using var first = new CertificateBuilder().SetSubject(x => x.SetCommonName("First")).Create();
        using var second = new CertificateBuilder().SetSubject(x => x.SetCommonName("Second")).Create();
        using var ecdsa = ECDsa.Create();
        var certs = new CertificateFinder().AddPem(first.ExportCertificatePem() + "\n" + second.ExportCertificatePem()).AddData([]);
        var key = new CertificateFinder().AddPem(ecdsa.ExportPkcs8PrivateKeyPem()).AddData([]);
        const string message = "Could not read the data, which holds nothing recognisable.";

        await Assert.That(() => certs.LoadCertificate()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => key.LoadKey(KeyAlgorithmFamily.Rsa)).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => certs.LoadCertificateWithPrivateKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a private key, but the PEM text holds a certificate, the data holds nothing recognisable.");
    }


    [Test]
    public async Task LoadKey_WithNoKeyOfTheFamily_SaysWhichThereAre()
    {
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder().AddPem(ecdsa.ExportSubjectPublicKeyInfoPem());

        await Assert.That(() => finder.LoadKey(KeyAlgorithmFamily.Rsa)).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a key of the Rsa family, but found only: ECDsa public key in the PEM text.");
        await Assert.That(() => finder.LoadPrivateKey(KeyAlgorithmFamily.ECDsa)).ThrowsExactly<CryptographicException>()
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
            await Assert.That(() => new CertificateFinder(files).AddFile(path).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessage($"A password is needed to open {path}. Give it when adding the input.");
            await Assert.That(() => new CertificateFinder(files).AddFile(path, "wrong").LoadKey()).ThrowsExactly<CryptographicException>()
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
        var finder = new CertificateFinder().AddPem(pem + "\n" + cert.ExportCertificatePem(), "secret");

        await Assert.That(() => finder.LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(
            "The key in the PEM text is encrypted in OpenSSL's old format, which .NET cannot read. "
            + "Convert it with: openssl pkcs8 -topk8 -in old.key -out new.key");
    }


    [Test]
    public async Task LoadKey_InATraditionalDsaFormat_SaysHowToConvertIt()
    {
        const string pem = """
            -----BEGIN DSA PRIVATE KEY-----
            MIIBzQIBAAKBgQDDoLQ51unAbEsuXa382c435qrb3JChWTkIxB/J8y8R31qnjGbM
            dlXOtU8yVmk6fTL6gJMQAFmQpoPm6U9Q4CJB6WQRcTWxjssQw9k8KFLlqAqSv7le
            uL1rmTL/T7Vo4gotc3dmh0GBIlTsg8m0VdfKnQJJjYZI5A7A8hmmORbgzwIdAN60
            qMExp7Mj0dFw/UbzzILQi10MSdVsjYnvuOMCgYEAhnmsnluQvCrZJxV2tcNUwzK7
            gYNCDdgfPVYY1UWz8RFYabnqsrsc/ma7UNT7/pj1NrWTG1MUHMGkxIq000fXexS0
            jHg2nfheuIhYdmDOewnuU7fHffSzEjIEQYIpqdhwCpiWhSjx2yBNrHiYKUBwDrYb
            JTW8qCP9t9cfAlkZWpICgYEAtGqn5+CKZVsYlUF+Tb1N9gIjEauPkuorGz3fkt4f
            p71NTNpVd7dPEXP4Lecmzd9Lhw2kNlPriATy7JnGyWp2SvLNzTYQoHd7rkjSyq9y
            WguMOTt+4F4/4unJUfxXDzt7a7k45hET0WczTWtIP50zL5l0YsBTPC+tjul796VJ
            Ml8CHQCaNxH8rkFeXpOqsT2/hH3UG7O2xo3kJXKHxF/v
            -----END DSA PRIVATE KEY-----
            """;

        await Assert.That(() => new CertificateFinder().AddPem(pem).LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(
            "The DSA PRIVATE KEY block on line 1 in the PEM text is not in a format that can be read. "
            + "Convert it with: openssl pkcs8 -topk8 -in old.key -out new.key");
    }


    [Test]
    public async Task LoadKey_InOpenSshFormat_SaysWhichKeysCanBeConvertedAndHow()
    {
        const string pem = """
            -----BEGIN OPENSSH PRIVATE KEY-----
            b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
            1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRpqUWhbgOn76v+zTp+6czDqWuBY63C
            9Cn/lyzuBiC1CYZLL8NGd5ZFGSCHdCiG/7pktw3VYvDezc0kgGhq/mT6AAAAmCiQkNUokJ
            DVAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGmpRaFuA6fvq/7N
            On7pzMOpa4FjrcL0Kf+XLO4GILUJhksvw0Z3lkUZIId0KIb/umS3DdVi8N7NzSSAaGr+ZP
            oAAAAgVZRiT9zxbGNCBMKRaQ3y/+WSSFykOJUMKYCGzI7FVJoAAAAA
            -----END OPENSSH PRIVATE KEY-----
            """;

        await Assert.That(() => new CertificateFinder().AddPem(pem).LoadKey()).ThrowsExactly<CryptographicException>().WithMessage(
            "The OPENSSH PRIVATE KEY block on line 1 in the PEM text is not in a format that can be read. "
            + "If it is an RSA or ECDSA key, convert a copy of the file with: ssh-keygen -p -m PKCS8 -f copy.key. "
            + "This overwrites the file it is given. Other kinds, such as Ed25519, cannot be loaded.");
    }


    [Test]
    [Arguments(null)]
    [Arguments("secret")]
    [Arguments("wrong")]
    public async Task LoadKey_EncryptedWithASchemeDotNetLacks_SaysHowToConvertItAndDoesNotBlameThePassword(string? password)
    {
        //PBES2 with scrypt, whose password is "secret"
        const string pem = """
            -----BEGIN ENCRYPTED PRIVATE KEY-----
            MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBA5W70vtH06BcYBGJiJ
            nVA+AgJAAAIBCAIBATAdBglghkgBZQMEASoEEMh88d/Eyp30PuLLf9yPo9kEgZAi
            80y935jFCkbds140lBqELgqyfrl4w+1zuuxm8/04NPAY53FBjgti5FkB2H+lyp69
            DllYHSWbPaqwkQJMey2KXajIBZuscQ9JRxF6nUKWVefybeS5sdjuC64J1FUkA/5E
            OZJR4+Tjy7MZUPkI0wie9dY7GxutdpGRU0/pAmWNJyOvmZMjJIZcIe6ycq8f42w=
            -----END ENCRYPTED PRIVATE KEY-----
            """;
        const string message = "is encrypted in a way that .NET does not support. "
            + "Convert it with: openssl pkcs8 -topk8 -in old.key -out new.key";
        var der = Convert.FromBase64String(pem[pem.IndexOf('\n')..pem.LastIndexOf("-----END", StringComparison.Ordinal)]);

        await Assert.That(() => new CertificateFinder().AddPem(pem, password).LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage($"The key in the PEM text {message}");
        await Assert.That(() => new CertificateFinder().AddData(der, password).LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage($"The key in the data {message}");
    }


    [Test]
    public async Task LoadKey_WithAPrivateKeyItCannotRecognise_DoesNotSettleForThePublicOne()
    {
        using var ecdsa = ECDsa.Create();
        var finder = new CertificateFinder().AddPem(PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3]) + "\n" + ecdsa.ExportSubjectPublicKeyInfoPem());

        await Assert.That(() => finder.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("The PRIVATE KEY block on line 1 in the PEM text is not in a format that can be read.");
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
            await Assert.That(() => new CertificateFinder().AddPem(pem).LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessageMatching("Could not read the * in the PEM text: The key is followed by unexpected data.");
        }
        await Assert.That(() => new CertificateFinder().AddData([.. rsa.ExportPkcs8PrivateKey(), 0]).LoadKey())
            .ThrowsExactly<CryptographicException>();
    }


    [Test]
    public async Task LoadKey_OfAnUnsupportedAlgorithm_NamesTheInputAndTheAlgorithm()
    {
        //An Ed25519 PKCS#8 key from RFC 8410 s10.3
        var der = Convert.FromBase64String("MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC");

        await Assert.That(() => new CertificateFinder().AddData(der).LoadKey()).ThrowsExactly<NotSupportedException>()
            .WithMessage("Could not read the 1.3.101.112 private key in the data: Unsupported key algorithm: 1.3.101.112");
    }


#if !NET10_0_OR_GREATER
    [Test]
    public async Task LoadKey_OfAPostQuantumKeyBeforeNet10_ThrowsPlatformNotSupported()
    {
        //A SubjectPublicKeyInfo naming ML-DSA-65 around an empty key: enough to be recognised, not loaded
        var der = Convert.FromHexString("3010300B0609608648016503040312030100");

        await Assert.That(() => new CertificateFinder().AddData(der).LoadKey()).ThrowsExactly<PlatformNotSupportedException>()
            .WithMessage("Could not read the MLDsa public key in the data: MLDsa keys require .NET 10 or later.");
    }
#endif


    [Test]
    public async Task LoadKey_WithADamagedPrivateKeyBesideItsPublicKey_RefusesToPassItOver()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        //The public key takes four lines
        var finder = new CertificateFinder().AddPem(ecdsa.ExportSubjectPublicKeyInfoPem() + "\n-----BEGIN PRIVATE KEY-----\nMIIB");

        await Assert.That(() => finder.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("The PRIVATE KEY block on line 5 in the PEM text is damaged.");
    }


    [Test]
    public async Task AddFile_ReadsNothingUntilALoadMethodRuns()
    {
        using var ecdsa = ECDsa.Create();
        var files = new MockFileSystem();
        var finder = new CertificateFinder(files).AddFile("later.pem");

        await Assert.That(() => finder.LoadKey()).Throws<FileNotFoundException>();
        files.AddFile("later.pem", new(ecdsa.ExportPkcs8PrivateKeyPem()));
        using var key = finder.LoadKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task Inputs_WhenNull_AreRefused()
    {
        var finder = new CertificateFinder();

        await Assert.That(() => finder.AddFile(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => finder.AddPem(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => finder.AddData(null!)).ThrowsExactly<ArgumentNullException>();
    }


    [Test]
    public async Task ToString_LeavesPasswordsOut()
    {
        var finder = new CertificateFinder().AddFile("a", "secret").AddPem("b", "secret").AddData([], "secret");

        await Assert.That(finder.ToString()).DoesNotContain("secret");
    }
}
