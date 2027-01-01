using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

using static FluentCertificates.TestTools;

namespace FluentCertificates;

public class CertificateFinderDirectoryTests
{
    private const string Password = TestKeys.Password;


    [Test]
    public async Task LoadCertificate_FromADirectory_PairsTheCertificateWithTheKeyBesideIt()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/privkey.pem"] = new(key.ExportPkcs8PrivateKeyPem())
        });

        using var cert = new CertificateFinder(files).AddDirectory("/certs").LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(original.Thumbprint);
        await Assert.That(cert.HasPrivateKey).IsTrue();
    }


    /// <summary>
    /// Each bad file also holds a good certificate where its fault allows one, which would make the load ambiguous if
    /// the file were not skipped whole. The line numbers are worked out by hand: the bad block opens on line 1.
    /// </summary>
    [Test]
    [Arguments("-----BEGIN CERTIFICATE-----\nAAAA\n", "The CERTIFICATE block on line 1 is damaged or not in a format that can be read.")]
    [Arguments("-----BEGIN CERTIFICATE-----\nMA4wBaADAgECMAADAwAAAA==\n-----END CERTIFICATE-----\n", "Could not read the CERTIFICATE block on line 1: *")]
    [Arguments("-----BEGIN PRIVATE KEY-----\nAAAA\n", "The PRIVATE KEY block on line 1 in /certs/bad.pem is damaged.")]
    [Arguments("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", "The key in /certs/bad.pem is encrypted in OpenSSL's old format*")]
    public async Task LoadCertificate_SkipsAndReportsOnceADirectoryFileItCannotRead(string bad, string message)
    {
        using var good = CreateCertificate("Good");
        using var other = CreateCertificate("Other");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(bad + other.ExportCertificatePem()),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });

        await AssertSkips(files, good, "/certs/bad.pem", message);
    }


    [Test]
    public async Task LoadCertificate_SkipsADirectoryFileNeedingAnotherPassword()
    {
        using var good = CreateCertificate("Good");
        using var other = CreateCertificate("Other");
        using var key = other.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(other.ExportCertificatePem() + "\n" + key.ExportEncryptedPkcs8PrivateKeyPem("other", TestKeys.Pbe)),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });

        await AssertSkips(files, good, "/certs/bad.pem", "A password is needed to open /certs/bad.pem.*");
        await AssertSkips(files, good, "/certs/bad.pem", "Could not open /certs/bad.pem with the password given.*", "wrong");
    }


    [Test]
    public async Task LoadCertificate_SkipsADirectoryPfxNeedingAnotherPassword()
    {
        using var good = CreateCertificate("Good");
        using var other = CreateCertificate("Other");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pfx"] = new(other.Export(X509ContentType.Pkcs12, "other")),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });

        //The message is .NET's own, so only its type can be relied on
        await AssertSkips(files, good, "/certs/bad.pfx", "*");
    }


    [Test]
    [Arguments("/certs/bad.crt")]
    [Arguments("/certs/bad.pfx")]
    public async Task LoadCertificate_SkipsADirectoryFileInWhichNothingIsRecognised(string path)
    {
        using var good = CreateCertificate("Good");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            [path] = new("Nothing to see here"),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });

        await AssertSkips(files, good, path, "The file holds no certificate in any encoding this source reads.");
    }


    [Test]
    public async Task LoadCertificate_PassesOverAPemFileInADirectoryHoldingNothing()
    {
        using var good = CreateCertificate("Good");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/notes.pem"] = new("Nothing to see here"),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });
        var failures = new List<string>();

        using var cert = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(good.Thumbprint);
        await Assert.That(failures).IsEmpty();
    }


    [Test]
    public async Task LoadCertificate_ReportsAMissingDirectoryAndCarriesOn()
    {
        using var good = CreateCertificate("Good");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["good.pem"] = new(good.ExportCertificatePem())
        });
        var failures = new List<(string Path, Exception Error)>();

        using var cert = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/missing", false, files) { OnLoadFailure = (path, ex) => failures.Add((path, ex)) })
            .AddFile("good.pem")
            .LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(good.Thumbprint);
        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo(["/missing"]);
        await Assert.That(failures[0].Error).IsTypeOf<DirectoryNotFoundException>();
    }


    [Test]
    public async Task LoadCertificate_MatchesKeysToCertificatesAcrossNamedSourcesAndDirectories()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/ssl/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/ssl/private/key.pem"] = new(key.ExportPkcs8PrivateKeyPem()),
            ["named.crt"] = new(original.ExportCertificatePem()),
            ["named.key"] = new(key.ExportPkcs8PrivateKeyPem())
        });
        var finder = new CertificateFinder(files);
        CertificateFinder[] cases = [
            finder.AddDirectory("/ssl/certs").AddDirectory("/ssl/private"),
            finder.AddDirectory("/ssl/private").AddDirectory("/ssl/certs"),
            finder.AddFile("named.key").AddDirectory("/ssl/certs"),
            finder.AddDirectory("/ssl/private").AddFile("named.crt")
        ];

        foreach (var item in cases) {
            using var cert = item.LoadCertificateWithPrivateKey();
            await Assert.That(cert.Thumbprint).IsEqualTo(original.Thumbprint);
            await Assert.That(cert.HasPrivateKey).IsTrue();
        }
    }


    [Test]
    public async Task LoadCertificate_PassesOverADirectoryKeyThatBelongsToNothing_ButNotANamedOne()
    {
        using var original = CreateCertificate("Example");
        using var unrelated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/other.pem"] = new(unrelated.ExportPkcs8PrivateKeyPem()),
            ["other.key"] = new(unrelated.ExportPkcs8PrivateKeyPem())
        });
        var finder = new CertificateFinder(files).AddDirectory("/certs");

        using var cert = finder.LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(original.Thumbprint);
        await Assert.That(cert.HasPrivateKey).IsFalse();
        await Assert.That(() => finder.AddFile("other.key").LoadCertificate())
            .Throws<CryptographicException>()
            .WithMessage("The ECDsa private key in other.key does not belong to any certificate supplied: CN=Example.");
        await Assert.That(() => finder.LoadCertificateWithPrivateKey())
            .Throws<CryptographicException>()
            .WithMessage("Expected a private key, but none could be attached to any certificate supplied: CN=Example.");
    }


    [Test]
    public async Task LoadCertificates_CountsACertificateReachedThroughAFileAndADirectoryOnce()
    {
        using var original = CreateCertificate("Example");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem())
        });

        var certs = new CertificateFinder(files).AddFile("/certs/cert.pem").AddDirectory("/certs").LoadCertificates();

        await Assert.That(certs.Select(x => x.Thumbprint)).IsEquivalentTo([original.Thumbprint]);
        certs[0].Dispose();
    }


    [Test]
    public async Task LoadCertificates_OpensPfxFilesAndEncryptedKeysWithTheDirectoryPassword()
    {
        using var inPfx = CreateCertificate("In PFX");
        using var besideKey = CreateCertificate("Beside key");
        using var key = besideKey.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pfx"] = new(inPfx.Export(X509ContentType.Pkcs12, Password)),
            ["/certs/b.pem"] = new(besideKey.ExportCertificatePem()),
            ["/certs/c.pem"] = new(key.ExportEncryptedPkcs8PrivateKeyPem(Password, TestKeys.Pbe))
        });

        var certs = new CertificateFinder(files).AddDirectory("/certs", password: Password).LoadCertificates();

        await Assert.That(certs.Select(x => x.Subject)).IsEquivalentTo(["CN=In PFX", "CN=Beside key"]);
        await Assert.That(certs.Select(x => x.HasPrivateKey)).IsEquivalentTo([true, true]);
        foreach (var cert in certs) {
            cert.Dispose();
        }
    }


    /// <summary>A directory file holding only a key is still reported as holding no certificate.</summary>
    [Test]
    public async Task LoadCertificate_UsesTheKeyOfADirectoryFileItReportsAsHoldingNoCertificate()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/key.der"] = new(key.ExportPkcs8PrivateKey())
        });
        var failures = new List<string>();

        using var cert = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .LoadCertificateWithPrivateKey();

        await Assert.That(cert.HasPrivateKey).IsTrue();
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/certs/key.der")]);
    }


    [Test]
    public async Task LoadCertificate_SkipsAndReportsADirectoryKeyThePlatformCannotImport()
    {
        using var good = CreateCertificate("Good");
        using var other = CreateCertificate("Other");
        byte[] ed25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, .. new byte[32]];
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(other.ExportCertificatePem() + "\n" + PemEncoding.WriteString("PRIVATE KEY", ed25519)),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });
        var failures = new List<(string Path, Exception Error)>();

        using var cert = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, ex) => failures.Add((path, ex)) })
            .LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(good.Thumbprint);
        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath("/certs/bad.pem")]);
        await Assert.That(failures[0].Error).IsTypeOf<NotSupportedException>();
    }


    /// <summary>
    /// The certificate names its key as id-ecDH, which has the point of the private key but which .NET attaches no key
    /// to.
    /// </summary>
    [Test]
    public async Task LoadCertificate_WhenADirectoryKeyCannotBeAttached_ReportsItAndGoesWithoutIt()
    {
        using var pair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var original = CreateEcdhOnlyCertificate(pair);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/privkey.pem"] = new(pair.ExportPkcs8PrivateKeyPem())
        });
        var failures = new List<string>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        using var one = finder.LoadCertificate();
        var all = finder.LoadCertificates();

        await Assert.That(one.HasPrivateKey).IsFalse();
        await Assert.That(all.Count).IsEqualTo(1);
        await Assert.That(all[0].HasPrivateKey).IsFalse();
        all[0].Dispose();
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/certs/privkey.pem"), TestPaths.GetFullPath("/certs/privkey.pem")]);
        await Assert.That(() => finder.LoadCertificateWithPrivateKey()).Throws<CryptographicException>();
    }


    [Test]
    public async Task LoadCertificate_WhenSeveralInADirectoryQualify_PointsToFindCertificates()
    {
        using var first = CreateCertificate("First");
        using var second = CreateCertificate("Second");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pem"] = new(first.ExportCertificatePem()),
            ["/certs/b.pem"] = new(second.ExportCertificatePem())
        });

        await Assert.That(() => new CertificateFinder(files).AddDirectory("/certs").LoadCertificate())
            .Throws<CryptographicException>()
            .WithMessage($"Expected one certificate, but any of these could be meant: CN=First (thumbprint {first.Thumbprint}), "
                + $"CN=Second (thumbprint {second.Thumbprint}). Use LoadCertificates() to load them all, or FindCertificates() to pick one.");
    }


    [Test]
    public async Task LoadCertificate_FromADirectoryWithNothingToRead_SaysSo()
    {
        var files = new MockFileSystem();
        files.Directory.CreateDirectory("/empty");

        await Assert.That(() => new CertificateFinder(files).AddDirectory("/empty").LoadCertificate())
            .Throws<CryptographicException>()
            .WithMessage("Expected a certificate, but nothing was read.");
    }


    [Test]
    public async Task LoadCertificate_WhenTheFailureCallbackThrows_EndsTheLoadWithItsException()
    {
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.crt"] = new("Nothing to see here")
        });
        var calls = 0;
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (_, _) => {
                calls++;
                throw new TimeoutException("Stop");
            }
        });

        await Assert.That(() => finder.LoadCertificate()).Throws<TimeoutException>();
        await Assert.That(calls).IsEqualTo(1);
    }


    [Test]
    public async Task LoadKey_AndTheRequestAndListMethods_ReadDirectoryFiles()
    {
        using var issuer = CreateIssuer();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CreateRequest(key);
        var revocations = CreateRevocationList(issuer);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/keys/key.pem"] = new(key.ExportPkcs8PrivateKeyPem()),
            ["/keys/request.der"] = new(request.RawData),
            ["/keys/revoked.pem"] = new(revocations.ToPemString()),
            ["/keys/issuer.crt"] = new(issuer.ExportCertificatePem())
        });
        var failures = new List<string>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/keys", false, files) {
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        using var loaded = finder.LoadKey();
        using var privateKey = finder.LoadPrivateKey();
        var csr = finder.LoadCertificateSigningRequest();
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/keys/request.der"), TestPaths.GetFullPath("/keys/request.der")]);
        failures.Clear();
        var crl = finder.LoadCertificateRevocationList();

        await Assert.That(loaded.ExportSubjectPublicKeyInfo()).IsEquivalentTo(key.ExportSubjectPublicKeyInfo());
        await Assert.That(privateKey.HasPrivateKey).IsTrue();
        await Assert.That(csr.CertificateRequest.SubjectName.Name).IsEqualTo("CN=Request");
        await Assert.That(crl.Issuer.Name).IsEqualTo("CN=Issuer");
        //The request is not what a revocation list load wants, so its file is one holding no certificate
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/keys/request.der")]);
    }


    [Test]
    [MethodDataSource(nameof(GetBadBlocks))]
    public async Task Load_SkipsADirectoryFileWithADamagedBlockOfTheKindItWants(
        LoadMethodPair load,
        string label,
        string message)
    {
        using var issuer = CreateIssuer();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CreateRequest(key);
        //Each bad file also holds what every load wants, which would make the load ambiguous if it were read
        var otherRequest = CreateRequest(other);
        var good = string.Join("\n", key.ExportPkcs8PrivateKeyPem(), PemEncoding.WriteString("CERTIFICATE REQUEST", request.RawData),
            CreateRevocationList(issuer).ToPemString());
        var bad = string.Join("\n", $"-----BEGIN {label}-----\nAAAA", other.ExportPkcs8PrivateKeyPem(),
            PemEncoding.WriteString("CERTIFICATE REQUEST", otherRequest.RawData), CreateRevocationList(issuer).ToPemString());
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(bad),
            ["/certs/good.pem"] = new(good)
        });
        var failures = new List<(string Path, Exception Error)>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, ex) => failures.Add((path, ex))
        });

        load.Run(finder);
        //A directory's file is named by its full path, and a named file as it was given
        var inDirectory = message.Replace("/certs/bad.pem", TestPaths.GetFullPath("/certs/bad.pem"));

        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath("/certs/bad.pem")]);
        await Assert.That(failures[0].Error.Message).IsEqualTo(inDirectory);
        await Assert.That(() => load.Run(new CertificateFinder(files).AddFile("/certs/bad.pem")))
            .Throws<CryptographicException>()
            .WithMessage(message);
    }


    public static IEnumerable<Func<(LoadMethodPair, string, string)>> GetBadBlocks()
    {
        var loads = CertificateFinderAsyncTests.GetLoads().Select(x => x()).ToDictionary(x => x.Name);
        yield return () => (loads["LoadKey"], "PRIVATE KEY", "The PRIVATE KEY block on line 1 in /certs/bad.pem is damaged.");
        yield return () => (loads["LoadCertificateSigningRequest"], "CERTIFICATE REQUEST",
            "The CERTIFICATE REQUEST block on line 1 in /certs/bad.pem is damaged.");
        yield return () => (loads["LoadCertificateRevocationList"], "X509 CRL", "The X509 CRL block on line 1 in /certs/bad.pem is damaged.");
    }


    [Test]
    public async Task LoadKey_PassesOverADamagedCertificateInADirectory()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pem"] = new("-----BEGIN CERTIFICATE-----\nAAAA\n" + key.ExportPkcs8PrivateKeyPem())
        });
        var failures = new List<string>();

        using var loaded = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .LoadPrivateKey();

        await Assert.That(failures).IsEmpty();
    }


    [Test]
    public async Task LoadCertificateSigningRequest_SkipsADirectoryRequestThatDoesNotVerify()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CreateRequest(key);
        var damaged = CreateRequest(other);
        var broken = damaged.RawData;
        broken[^1] ^= 1;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.der"] = new(broken),
            ["/certs/good.pem"] = new(PemEncoding.WriteString("CERTIFICATE REQUEST", request.RawData))
        });
        var failures = new List<(string Path, Exception Error)>();

        var csr = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, ex) => failures.Add((path, ex)) })
            .LoadCertificateSigningRequest();

        await Assert.That(csr.RawData.ToArray()).IsEquivalentTo(request.RawData);
        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath("/certs/bad.der")]);
        await Assert.That(failures[0].Error.Message).StartsWith($"Could not read the certificate signing request in {TestPaths.GetFullPath("/certs/bad.der")}: ");
    }


    [Test]
    public async Task LoadCertificateSigningRequest_DoesNotOpenADirectoryPfx()
    {
        using var other = CreateCertificate("Other");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CreateRequest(key);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pfx"] = new(other.Export(X509ContentType.Pkcs12, "other")),
            ["/certs/b.pem"] = new(PemEncoding.WriteString("CERTIFICATE REQUEST", request.RawData))
        });
        var failures = new List<string>();

        new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .LoadCertificateSigningRequest();

        await Assert.That(failures).IsEmpty();
    }


    [Test]
    public async Task LoadPrivateKey_SkipsAndReportsADirectoryKeyThePlatformCannotImport()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] ed25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, .. new byte[32]];
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(PemEncoding.WriteString("PRIVATE KEY", ed25519)),
            ["/certs/good.pem"] = new(key.ExportPkcs8PrivateKeyPem())
        });
        var failures = new List<string>();

        using var loaded = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .LoadPrivateKey();

        await Assert.That(loaded.ExportSubjectPublicKeyInfo()).IsEquivalentTo(key.ExportSubjectPublicKeyInfo());
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/certs/bad.pem")]);
    }


    [Test]
    public async Task Load_SkipsAndReportsADirectoryFileThatCannotBeOpened()
    {
        using var good = CreateCertificate("Good");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/locked.pem"] = new(good.ExportCertificatePem()) { AllowedFileShare = FileShare.None },
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });
        var failures = new List<(string Path, Exception Error)>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, ex) => failures.Add((path, ex))
        });

        using var cert = finder.LoadCertificate();

        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath("/certs/locked.pem")]);
        await Assert.That(failures[0].Error).IsTypeOf<IOException>();
        await Assert.That(() => new CertificateFinder(files).AddFile("/certs/locked.pem").LoadCertificate())
            .Throws<IOException>();
    }


    [Test]
    public async Task AddDirectory_LeavesTheKeyStorageFlagsUnset()
    {
        var finder = new CertificateFinder(new MockFileSystem())
            .AddDirectory("/one")
            .AddDirectories("/two", "/three")
            .AddDirectories(["/four"], recurse: true);

        var sources = finder.Sources.Cast<CertificateDirectorySource>().ToList();

        await Assert.That(sources.Select(x => x.KeyStorageFlags)).IsEquivalentTo(new X509KeyStorageFlags?[4]);
        await Assert.That(sources[0].ToString()).Contains("KeyStorageFlags = null");
    }


    /// <summary>
    /// .NET refuses to load a PFX with these flags on every platform, so whether it is read tells which flags were used.
    /// </summary>
    [Test]
    public async Task ADirectoryPfx_IsLoadedWithTheFindersFlags_UnlessTheDirectoryHasItsOwn()
    {
        const X509KeyStorageFlags refused = X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet;
        using var original = CreateCertificate("Example");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pfx"] = new(original.Export(X509ContentType.Pkcs12))
        });
        var finder = new CertificateFinder(files);
        var failures = new List<Exception>();
        var unset = new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (_, ex) => failures.Add(ex) };
        var own = unset with { KeyStorageFlags = X509KeyStorageFlags.DefaultKeySet };
        var refusing = unset with { KeyStorageFlags = refused };

        using var loaded = finder.SetKeyStorageFlags(refused).AddSource(own).LoadCertificate();
        var found = finder.SetKeyStorageFlags(refused).AddSource(own).FindCertificates().ToList();
        await Assert.That(found.Count).IsEqualTo(1);
        found[0].Certificate.Dispose();
        await Assert.That(failures).IsEmpty();

        CertificateFinder[] cases = [finder.SetKeyStorageFlags(refused).AddSource(unset), finder.AddSource(refusing)];
        foreach (var item in cases) {
            await Assert.That(item.FindCertificates().ToList()).IsEmpty();
            await Assert.That(() => item.LoadCertificate()).Throws<CryptographicException>();
        }
        await Assert.That(failures.Count).IsEqualTo(4);
        await Assert.That(failures.TrueForAll(x => x is ArgumentException)).IsTrue();
    }


    /// <summary>
    /// Loads from <c>/certs</c>, expecting <paramref name="good"/> and one report of <paramref name="path"/>.
    /// </summary>
    private static async Task AssertSkips(
        MockFileSystem files,
        X509Certificate2 good,
        string path,
        string message,
        string? password = null)
    {
        var failures = new List<(string Path, Exception Error)>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            Password = password,
            OnLoadFailure = (failed, ex) => failures.Add((failed, ex))
        });

        using var cert = finder.LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(good.Thumbprint);
        await Assert.That(failures.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath(path)]);
        await Assert.That(failures[0].Error).IsTypeOf<CryptographicException>();
        await Assert.That(failures[0].Error.Message).Matches("^" + Regex.Escape(message.Replace(path, TestPaths.GetFullPath(path))).Replace("\\*", ".*") + "$");
    }


    private static X509Certificate2 CreateEcdhOnlyCertificate(ECDsa key)
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = new PublicKey(key);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Example"),
            new PublicKey(new Oid("1.3.132.1.12"), publicKey.EncodedParameters, publicKey.EncodedKeyValue),
            HashAlgorithmName.SHA256);
        return request.Create(
            new X500DistinguishedName("CN=Issuer"),
            X509SignatureGenerator.CreateForECDsa(signer),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1),
            [1]);
    }


    private static X509Certificate2 CreateIssuer()
        => new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Issuer")).Create();


    private static CertificateSigningRequest CreateRequest(ECDsa key)
        => new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("Request"))
            .SetKeyPair(key)
            .CreateCertificateSigningRequest();


    private static CertificateRevocationList CreateRevocationList(X509Certificate2 issuer)
        => new X509CrlBuilder().SetIssuer(issuer).SetCrlNumber(1).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
}
