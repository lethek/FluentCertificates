using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography.X509Certificates;

using static FluentCertificates.AgreementFiles;

namespace FluentCertificates;

/// <summary>A file that <see cref="CertificateLoader"/> loads, <see cref="CertificateQuery"/> finds too, and the same for one it refuses.</summary>
public class QueryLoaderAgreementTests
{
    [Test]
    [Arguments("DER certificate", true)]
    [Arguments("DER certificate, then a newline", true)]
    [Arguments("DER certificate, then a public key", true)]
    [Arguments("DER certificate, then something unreadable", false)]
    [Arguments("DER certificate, cut short", false)]
    [Arguments("PEM certificate", true)]
    [Arguments("PEM certificate labelled X509 CERTIFICATE", true)]
    [Arguments("PEM certificate labelled TRUSTED CERTIFICATE", true)]
    [Arguments("PEM certificate labelled as something else", true)]
    [Arguments("PEM certificate beside a damaged one", false)]
    [Arguments("PEM certificate beside an unreadable X509 CERTIFICATE", false)]
    [Arguments("PEM certificate beside an unreadable block of another kind", true)]
    [Arguments("PEM certificate beside a public key labelled CERTIFICATE", true)]
    [Arguments("PEM certificate beside a PKCS#7 message that holds none", true)]
    [Arguments("PKCS#7 message that holds none", false)]
    [Arguments("DER PKCS#7", true)]
    [Arguments("PEM PKCS#7", true)]
    [Arguments("PFX", true)]
    [Arguments("PFX, then a newline", true)]
    [Arguments("PFX as PEM", true)]
    [Arguments("PFX with another password", false)]
    [Arguments("PFX holding only a key", false)]
    [Arguments("Text", false)]
    [Arguments("Nothing", false)]
    public async Task QueryAndLoader_AgreeOnWhatAFileHolds(string content, bool isRead)
    {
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
