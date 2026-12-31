using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography.X509Certificates;

using static FluentCertificates.AgreementFiles;

namespace FluentCertificates;

/// <summary>A file that <see cref="CertificateLoader"/> loads, <see cref="CertificateQuery"/> finds too, and the same for one it refuses.</summary>
public class QueryLoaderAgreementTests
{
    [Test]
    [MethodDataSource(typeof(AgreementFiles), nameof(AgreementFiles.GetCases))]
    public async Task QueryAndLoader_AgreeOnWhatAFileHolds(string content, Outcome outcome)
    {
        var isRead = outcome == Outcome.Read;
        using var cert = CreateCertificate();
        var data = CreateFile(content, cert);
        string[] expected = isRead ? [cert.Thumbprint] : [];

        await Assert.That(Load(data)).IsEquivalentTo(expected);
        //The name of a file does not say how to read it
        foreach (var name in new[] { "file.crt", "file.pem", "file.pfx" }) {
            var (found, reported) = Find(name, data);
            await Assert.That(found).IsEquivalentTo(expected).Because(name);
            //A .pem file may hold no certificates, so not all that are refused are reported
            if (isRead || name != "file.pem") {
                await Assert.That(reported).IsEqualTo(!isRead).Because(name);
            }
        }
    }


    private static (List<string> Found, bool Reported) Find(string name, byte[] data)
    {
        var files = new MockFileSystem();
        files.AddFile($"/files/{name}", new MockFileData(data));
        var reported = false;
        var source = new CertificateDirectorySource("/files", fileSystem: files) {
            Password = Password,
            OnLoadFailure = (_, _) => reported = true
        };
        var found = new CertificateLoader().AddSource(source).FindCertificates().AsEnumerable().Select(x => {
            using (x.Certificate) {
                return x.Certificate.Thumbprint;
            }
        }).ToList();
        return (found, reported);
    }
}
