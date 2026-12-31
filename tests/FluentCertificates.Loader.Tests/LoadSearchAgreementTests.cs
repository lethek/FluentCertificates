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
        var empty = new CertificateLoader(files);
        List<CertificateLoader> loaders = [empty.AddData(data, Password), ..names.Select(x => empty.AddFile(x, Password))];
        //Only a PFX gives these certificates a key
        (string, bool)[] expected = outcome == Outcome.Read ? [(cert.Thumbprint, content.StartsWith("PFX", StringComparison.Ordinal))] : [];

        foreach (var loader in loaders) {
            var (loaded, loadFailure) = Attempt(() => loader.LoadCertificates().Cast<X509Certificate2>());
            var (found, searchFailure) = Attempt(() => loader.FindCertificates().AsEnumerable().Select(x => x.Certificate));

            var source = loader.Sources.Single().ToString();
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
