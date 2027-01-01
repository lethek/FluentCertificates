using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;

using static FluentCertificates.TestTools;

namespace FluentCertificates;

public class CertificateFinderDirectoryExtensionTests
{
    [Test]
    [Arguments(".key")]
    [Arguments(".p8")]
    [Arguments(".KEY")]
    public async Task LoadKey_FromADirectory_ReadsAKeyFile(string extension)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/keys/server" + extension] = new(key.ExportPkcs8PrivateKeyPem())
        });

        using var loaded = new CertificateFinder(files).AddDirectory("/keys").LoadKey();

        await Assert.That(loaded.ExportSubjectPublicKeyInfo()).IsEquivalentTo(key.ExportSubjectPublicKeyInfo());
    }


    [Test]
    [Arguments("pem")]
    [Arguments("*.pem")]
    [Arguments("*.PEM")]
    public async Task LoadKey_WithAnExtensionWrittenWithoutItsDot_ReadsThoseFiles(string extension)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/keys/server.pem"] = new(key.ExportPkcs8PrivateKeyPem()) });
        var source = new CertificateDirectorySource("/keys", false, files) { Extensions = [extension] };

        using var added = new CertificateFinder(files).AddDirectory("/keys", extensions: [extension]).LoadKey();
        using var set = new CertificateFinder(files).AddSource(source).LoadKey();

        await Assert.That(added.HasPrivateKey).IsTrue();
        await Assert.That(set.HasPrivateKey).IsTrue();
        await Assert.That(source).IsEqualTo(source with { Extensions = [".pem"] });
    }


    [Test]
    public async Task LoadKey_WithAnEmptyExtension_ReadsFilesThatHaveNone()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/keys/server"] = new(key.ExportPkcs8PrivateKeyPem()),
            ["/keys/other.pem"] = new("Nothing to see here")
        });

        using var loaded = new CertificateFinder(files).AddDirectory("/keys", extensions: [""]).LoadKey();

        await Assert.That(loaded.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task LoadRequestAndRevocationList_FromADirectory_ReadTheirFiles()
    {
        using var issuer = new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Issuer")).Create();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateBuilder().SetSubject(x => x.SetCommonName("Request")).SetKeyPair(key).CreateCertificateSigningRequest();
        var revocations = new X509CrlBuilder().SetIssuer(issuer).SetCrlNumber(1).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/request.csr"] = new(request.RawData),
            ["/certs/revoked.crl"] = new(revocations.RawData.ToArray())
        });
        var finder = new CertificateFinder(files).AddDirectory("/certs");

        var csr = finder.LoadCertificateSigningRequest();
        var crl = finder.LoadCertificateRevocationList();

        await Assert.That(csr.CertificateRequest.SubjectName.Name).IsEqualTo("CN=Request");
        await Assert.That(crl.Issuer.Name).IsEqualTo("CN=Issuer");
    }


    [Test]
    public async Task LoadCertificate_FromADirectory_MatchesAKeyFileToItsCertificate()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/server.crt"] = new(original.RawData),
            ["/certs/server.key"] = new(key.ExportPkcs8PrivateKeyPem())
        });

        using var cert = new CertificateFinder(files).AddDirectory("/certs").LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(original.Thumbprint);
        await Assert.That(cert.HasPrivateKey).IsTrue();
    }


    /// <summary>The empty sequence is DER of no kind, and a private key is binary that holds no certificate.</summary>
    [Test]
    [Arguments(".key")]
    [Arguments(".p8")]
    [Arguments(".csr")]
    [Arguments(".crl")]
    public async Task AFileWithAKeyOrRequestExtension_MayHoldNoCertificateButMustHoldSomethingRecognised(string extension)
    {
        using var good = CreateCertificate("Good");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/good.pem"] = new(good.ExportCertificatePem()),
            ["/certs/binary" + extension] = new(key.ExportPkcs8PrivateKey()),
            ["/certs/text" + extension] = new(key.ExportPkcs8PrivateKeyPem()),
            ["/certs/empty" + extension] = new(""),
            ["/certs/junk" + extension] = new("Nothing to see here")
        });
        var failures = new List<string>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        using var cert = finder.LoadCertificate();
        await AssertReportsAndClear(failures, "/certs/empty" + extension, "/certs/junk" + extension);

        var found = finder.FindCertificates().ToList();
        await Assert.That(found.Select(x => x.Certificate.Thumbprint)).IsEquivalentTo([good.Thumbprint]);
        await AssertReportsAndClear(failures, "/certs/empty" + extension, "/certs/junk" + extension);
        found[0].Certificate.Dispose();
    }


    [Test]
    public async Task ACallersExtensions_ReplaceTheDefaults_AndNothingElseIsOpened()
    {
        using var first = CreateCertificate("First");
        using var second = CreateCertificate("Second");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.cert"] = new(first.ExportCertificatePem()),
            ["/certs/b.CERT"] = new(second.RawData),
            //Either would be reported if it were opened
            ["/certs/c.pem"] = new(first.ExportCertificatePem()) { AllowedFileShare = FileShare.None },
            ["/certs/d.crt"] = new("Nothing to see here")
        });
        var failures = new List<string>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            Extensions = [".cert"],
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        using var loaded = new DisposableCollection(finder.LoadCertificates());
        var found = finder.FindCertificates().ToList();

        string[] expected = [first.Thumbprint, second.Thumbprint];
        await Assert.That(loaded.Thumbprints).IsEquivalentTo(expected, CollectionOrdering.Any);
        await Assert.That(found.Select(x => x.Certificate.Thumbprint)).IsEquivalentTo(expected, CollectionOrdering.Any);
        await Assert.That(failures).IsEmpty();
        found.ForEach(x => x.Certificate.Dispose());
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AFileWithACallersExtension_IsReportedOnlyWhenUnrecognisedOrDamaged(bool async)
    {
        using var good = CreateCertificate("Good");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/good.secret"] = new(good.ExportCertificatePem()),
            ["/certs/key.secret"] = new(key.ExportPkcs8PrivateKey()),
            ["/certs/junk.secret"] = new("Nothing to see here"),
            ["/certs/bad-cert.secret"] = new("-----BEGIN CERTIFICATE-----\nAAAA\n"),
            ["/certs/bad-key.secret"] = new("-----BEGIN PRIVATE KEY-----\nAAAA\n")
        });
        var failures = new List<string>();
        var finder = new CertificateFinder(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            Extensions = [".secret"],
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        using var cert = async ? await finder.LoadCertificateAsync() : finder.LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(good.Thumbprint);
        await AssertReportsAndClear(failures, "/certs/junk.secret", "/certs/bad-cert.secret", "/certs/bad-key.secret");

        //A search wants private keys too, so it reports what the load did
        var found = new List<CertificateFinderResult>();
        if (async) {
            await foreach (var result in finder.FindCertificates().AsAsyncEnumerable()) {
                found.Add(result);
            }
        } else {
            found.AddRange(finder.FindCertificates());
        }
        await Assert.That(found.Count).IsEqualTo(1);
        await AssertReportsAndClear(failures, "/certs/junk.secret", "/certs/bad-cert.secret", "/certs/bad-key.secret");
        found[0].Certificate.Dispose();
    }


    [Test]
    public async Task AnExtensionReadByDefault_KeepsItsRuleInACallersList()
    {
        using var good = CreateCertificate("Good");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/good.pem"] = new(good.ExportCertificatePem()),
            ["/certs/notes.pem"] = new("Nothing to see here"),
            ["/certs/key.crt"] = new(key.ExportPkcs8PrivateKey())
        });
        var failures = new List<string>();

        using var cert = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) {
                Extensions = [".PEM", ".crt"],
                OnLoadFailure = (path, _) => failures.Add(path)
            })
            .LoadCertificate();

        await AssertReportsAndClear(failures, "/certs/key.crt");
    }


    [Test]
    public async Task AddDirectoryAndAddDirectories_TakeExtensions_WhichTheSearchPatternOnlyNarrows()
    {
        using var first = CreateCertificate("First");
        using var second = CreateCertificate("Second");
        using var third = CreateCertificate("Third");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/one/keep.cert"] = new(first.ExportCertificatePem()),
            ["/one/skip.cert"] = new(third.ExportCertificatePem()),
            ["/one/keep.pem"] = new(third.ExportCertificatePem()),
            ["/two/keep.cert"] = new(second.ExportCertificatePem())
        });

        using var one = new DisposableCollection(new CertificateFinder(files)
            .AddDirectory("/one", searchPattern: "keep.*", extensions: [".cert"])
            .LoadCertificates());
        using var both = new DisposableCollection(new CertificateFinder(files)
            .AddDirectories(["/one", "/two"], searchPattern: "keep.*", extensions: [".cert"])
            .LoadCertificates());

        await Assert.That(one.Thumbprints).IsEquivalentTo([first.Thumbprint]);
        await Assert.That(both.Thumbprints).IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
        await Assert.That(() => new CertificateFinder(files)
                .AddDirectory("/one", searchPattern: "*.pem", extensions: [".cert"])
                .LoadCertificates())
            .Throws<CryptographicException>()
            .WithMessage("Expected a certificate, but nothing was read.");
    }


    [Test]
    public async Task DirectorySources_AreEqualByTheirExtensions_IgnoringCaseAndOrder()
    {
        var files = new MockFileSystem();
        var source = new CertificateDirectorySource("/certs", false, files);
        var first = source with { Extensions = [".cert", ".key"] };
        var same = source with { Extensions = [".KEY", ".cert", ".Cert"] };

        await Assert.That(same).IsEqualTo(first);
        await Assert.That(same.GetHashCode()).IsEqualTo(first.GetHashCode());
        await Assert.That(source with { Extensions = [".cert"] }).IsNotEqualTo(first);
        await Assert.That(source with { Extensions = [] }).IsNotEqualTo(source);
        await Assert.That(source).IsNotEqualTo(first);
        await Assert.That(first.ToString()).Contains("Extensions = [.cert, .key]");
        await Assert.That(source.ToString()).Contains("Extensions = null");
    }


    [Test]
    public async Task DirectorySourcesWithEqualExtensions_AreReadOnce()
    {
        using var good = CreateCertificate("Good");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.cert"] = new(good.ExportCertificatePem()),
            ["/certs/b.pem"] = new(good.ExportCertificatePem())
        });
        var finder = new CertificateFinder(files)
            .AddDirectory("/certs", extensions: [".cert"])
            .AddDirectory("/certs", extensions: [".CERT"]);

        var once = finder.FindCertificates().ToList();
        var twice = finder.AddDirectory("/certs", extensions: [".pem"]).FindCertificates().ToList();

        await Assert.That(once.Count).IsEqualTo(1);
        await Assert.That(twice.Count).IsEqualTo(2);
        once.Concat(twice).ToList().ForEach(x => x.Certificate.Dispose());
    }


    private sealed class DisposableCollection(X509Certificate2Collection certificates) : IDisposable
    {
        public IEnumerable<string> Thumbprints => certificates.Select(x => x.Thumbprint);

        public void Dispose()
        {
            foreach (var cert in certificates) {
                cert.Dispose();
            }
        }
    }


    private static async Task AssertReportsAndClear(List<string> failures, params string[] paths)
    {
        await Assert.That(failures).IsEquivalentTo(paths.Select(TestPaths.GetFullPath), CollectionOrdering.Any);
        failures.Clear();
    }
}
