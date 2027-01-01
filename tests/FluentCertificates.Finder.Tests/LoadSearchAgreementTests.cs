using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using static FluentCertificates.AgreementFiles;

namespace FluentCertificates;

/// <summary>A search over a source finds what a load of it returns, and refuses what the load cannot read.</summary>
public class LoadSearchAgreementTests
{
    [Test]
    [MethodDataSource(typeof(AgreementFiles), nameof(AgreementFiles.GetCases))]
    public async Task LoadAndSearch_AgreeOnWhatASourceHolds(string content, Outcome outcome)
    {
        using var cert = CreateCertificate();
        var data = CreateFile(content, cert);
        var files = new MockFileSystem();
        //The name of a file does not say how to read it
        string[] names = ["file.crt", "file.pem", "file.pfx"];
        foreach (var name in names) {
            files.AddFile(name, new MockFileData(data));
        }
        var empty = new CertificateFinder(files);
        List<CertificateFinder> finders = [empty.AddData(data, Password), ..names.Select(x => empty.AddFile(x, Password))];
        //Only a PFX gives these certificates a key
        (string, bool)[] expected = outcome == Outcome.Read ? [(cert.Thumbprint, content.StartsWith("PFX", StringComparison.Ordinal))] : [];

        foreach (var finder in finders) {
            var (loaded, loadFailure) = Attempt(() => finder.LoadCertificates().Cast<X509Certificate2>());
            var (found, searchFailure) = Attempt(() => finder.FindCertificates().AsEnumerable().Select(x => x.Certificate));

            var source = finder.Sources.Single().ToString();
            await Assert.That(loaded).IsEquivalentTo(expected).Because(source!);
            await Assert.That(found).IsEquivalentTo(expected).Because(source!);
            await Assert.That(loadFailure is null).IsEqualTo(outcome == Outcome.Read).Because(source!);
            await Assert.That(searchFailure is null).IsEqualTo(outcome != Outcome.Refused).Because(source!);
            if (searchFailure != null) {
                await Assert.That(searchFailure.GetType()).IsEqualTo(loadFailure!.GetType()).Because(source!);
                //A load looks for a certificate first, which a search does not require
                if (!loadFailure.Message.StartsWith("Expected a certificate", StringComparison.Ordinal)) {
                    await Assert.That(searchFailure.Message).IsEqualTo(loadFailure.Message).Because(source!);
                }
            }
        }
    }


    [Test]
    public async Task LoadAndSearch_PairAKeyAlike_WhereverItAndItsCertificateComeFrom()
    {
        using var cert = CreateCertificate();
        using var bare = new CertificateFinder().AddData(cert.RawData).LoadCertificate();
        using var key = new CertificateKey(cert.GetECDsaPrivateKey()!);
        var keyPem = key.ExportPkcs8PrivateKeyPem();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(cert.ExportCertificatePem()),
            ["/keys/key.pem"] = new(keyPem)
        });
        var empty = new CertificateFinder(files);
        Func<CertificateFinder, CertificateFinder>[] certificates = [
            x => x.AddFile("/certs/cert.pem"),
            x => x.AddDirectory("/certs"),
            x => x.AddData(cert.RawData),
            x => x.AddPem(cert.ExportCertificatePem()),
            x => x.AddCertificates(bare),
            x => x.AddSource(new StubSource("Stub", "at", bare))
        ];
        Func<CertificateFinder, CertificateFinder>[] keys = [
            x => x.AddKeys(key),
            x => x.AddFile("/keys/key.pem"),
            x => x.AddDirectory("/keys"),
            x => x.AddPem(keyPem)
        ];

        foreach (var addKey in keys) {
            foreach (var addCertificate in certificates) {
                //The key first and last, as the order of the sources is not to matter
                foreach (var finder in new[] { addCertificate(addKey(empty)), addKey(addCertificate(empty)) }) {
                    var (loaded, _) = Attempt(() => finder.LoadCertificates().Cast<X509Certificate2>());
                    var (found, _) = Attempt(() => finder.FindCertificates().AsEnumerable().Select(x => x.Certificate));

                    var sources = string.Join(", ", finder.Sources);
                    await Assert.That(loaded).IsEquivalentTo([(cert.Thumbprint, true)]).Because(sources);
                    await Assert.That(found).IsEquivalentTo([(cert.Thumbprint, true)]).Because(sources);
                }
            }
        }
        await Assert.That(bare.Handle).IsNotEqualTo(IntPtr.Zero);
    }


    private static (List<(string Thumbprint, bool HasPrivateKey)> Certificates, Exception? Failure) Attempt(Func<IEnumerable<X509Certificate2>> read)
    {
        try {
            return (read().Select(x => {
                using (x) {
                    return (x.Thumbprint, x.HasPrivateKey);
                }
            }).ToList(), null);
        } catch (CryptographicException ex) {
            return ([], ex);
        }
    }
}
