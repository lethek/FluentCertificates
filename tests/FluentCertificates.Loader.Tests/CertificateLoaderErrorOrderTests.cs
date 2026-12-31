using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using static FluentCertificates.AgreementFiles;

namespace FluentCertificates;

/// <summary>
/// With several bad sources, which error a load and a search throw, and the order OnLoadFailure is told of files.
/// A load reads every input, then every named key, then the certificates. A search finishes one source at a time,
/// so the two can differ.
/// </summary>
public class CertificateLoaderErrorOrderTests
{
    private const string BadCert = "The CERTIFICATE block on line 1 in /bad.pem is damaged.";
    private const string NeedsPassword = "A password is needed to open /enc.pem. Give it when adding the input.";
    private const string Junk = "Could not read /junk.bin, which holds nothing recognisable.";
    private const string Missing = "/missing.pem";


    [Test]
    [Arguments("/bad.pem /enc.pem", NeedsPassword, BadCert)]
    [Arguments("/enc.pem /bad.pem", NeedsPassword, NeedsPassword)]
    [Arguments("/bad.pem /missing.pem", Missing, BadCert)]
    [Arguments("/junk.bin /bad.pem", BadCert, Junk)]
    [Arguments("/bad.pem /junk.bin", BadCert, BadCert)]
    public async Task SeveralBadNamedFiles_LoadAndSearchEachThrowTheirOwnFirstError(string paths, string load, string search)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/bad.pem"] = new(DamagedBlock),
            ["/enc.pem"] = new(key.ExportEncryptedPkcs8PrivateKeyPem(
                Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000))),
            ["/junk.bin"] = new([1, 2, 3])
        });
        var loader = paths.Split(' ').Aggregate(new CertificateLoader(files), (x, path) => x.AddFile(path));

        await AssertErrors(loader, load, search);
    }


    /// <summary>A search gathers the keys of each file in turn, and only then reads the certificates of the others.</summary>
    [Test]
    public async Task SeveralBadDirectoryFiles_AreReportedInTheOrderEachReadsThem()
    {
        var (files, reports) = CreateDirectory();
        var loader = new CertificateLoader(files).AddSource(CreateSource(files, reports));

        await AssertReports(loader, reports,
            load: ["3.pem", "1.crt", "2.key"],
            search: ["2.key", "3.pem", "1.crt"]);
    }


    [Test]
    public async Task ABadNamedFileAfterADirectory_StopsASearchBeforeItReadsTheDirectoryCertificates()
    {
        var (files, reports) = CreateDirectory();
        files.AddFile("/bad.pem", new MockFileData(DamagedBlock));
        var loader = new CertificateLoader(files).AddSource(CreateSource(files, reports)).AddFile("/bad.pem");

        await AssertReports(loader, reports,
            load: ["3.pem", "1.crt", "2.key"],
            search: ["2.key", "3.pem"]);
        await AssertErrors(loader, BadCert, BadCert);
    }


    [Test]
    public async Task ABadNamedKeyAfterADirectory_StopsALoadBeforeItReadsTheDirectoryCertificates()
    {
        var (files, reports) = CreateDirectory();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        files.AddFile("/enc.pem", new MockFileData(key.ExportEncryptedPkcs8PrivateKeyPem(
            Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000))));
        var loader = new CertificateLoader(files).AddSource(CreateSource(files, reports)).AddFile("/enc.pem");

        await AssertReports(loader, reports,
            load: ["3.pem"],
            search: ["2.key", "3.pem"]);
        await AssertErrors(loader, NeedsPassword, NeedsPassword);
    }


    /// <summary>A bad certificate, a bad key and a file that cannot be opened.</summary>
    private static (MockFileSystem Files, List<string> Reports) CreateDirectory()
        => (new(new Dictionary<string, MockFileData> {
            ["/dir/1.crt"] = new([1, 2, 3]),
            ["/dir/2.key"] = new("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            ["/dir/3.pem"] = new("locked") { AllowedFileShare = FileShare.None }
        }), []);


    private static CertificateDirectorySource CreateSource(MockFileSystem files, List<string> reports)
        => new("/dir", fileSystem: files) { OnLoadFailure = (path, _) => reports.Add(Path.GetFileName(path)) };


    private static async Task AssertReports(CertificateLoader loader, List<string> reports, string[] load, string[] search)
    {
        foreach (var (run, expected) in new[] { (Load(loader), load), (LoadAsync(loader), load), (Search(loader), search), (SearchAsync(loader), search) }) {
            reports.Clear();
            await Attempt(run);
            await Assert.That(string.Join(" ", reports)).IsEqualTo(string.Join(" ", expected));
        }
    }


    private static async Task AssertErrors(CertificateLoader loader, string load, string search)
    {
        foreach (var (run, expected) in new[] { (Load(loader), load), (LoadAsync(loader), load), (Search(loader), search), (SearchAsync(loader), search) }) {
            var failure = await Attempt(run);
            if (expected == Missing) {
                await Assert.That(failure).IsTypeOf<FileNotFoundException>();
                await Assert.That(failure!.Message).Contains(Missing);
            } else {
                await Assert.That(failure?.Message).IsEqualTo(expected);
            }
        }
    }


    private static Func<Task> Load(CertificateLoader loader)
        => () => {
            Dispose(loader.LoadCertificates());
            return Task.CompletedTask;
        };


    private static Func<Task> LoadAsync(CertificateLoader loader)
        => async () => Dispose(await loader.LoadCertificatesAsync());


    private static Func<Task> Search(CertificateLoader loader)
        => () => {
            foreach (var result in loader.FindCertificates().AsEnumerable()) {
                result.Certificate.Dispose();
            }
            return Task.CompletedTask;
        };


    private static Func<Task> SearchAsync(CertificateLoader loader)
        => async () => {
            await foreach (var result in loader.FindCertificates().AsAsyncEnumerable()) {
                result.Certificate.Dispose();
            }
        };


    private static void Dispose(X509Certificate2Collection certs)
    {
        foreach (var cert in certs) {
            cert.Dispose();
        }
    }


    private static async Task<Exception?> Attempt(Func<Task> run)
    {
        try {
            await run();
            return null;
        } catch (Exception ex) {
            return ex;
        }
    }
}
