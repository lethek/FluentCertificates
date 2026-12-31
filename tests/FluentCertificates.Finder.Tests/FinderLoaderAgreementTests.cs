using System.Formats.Asn1;
using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FluentCertificates;

/// <summary>A file that <see cref="CertificateLoader"/> reads, <see cref="CertificateFinder"/> reads too, and the same for one it refuses.</summary>
public class FinderLoaderAgreementTests
{
    private const string Password = "hunter2";
    private const string DamagedBlock = "-----BEGIN CERTIFICATE-----\nM!I\n-----END CERTIFICATE-----\n";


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
    public async Task FinderAndLoader_AgreeOnWhatAFileHolds(string content, bool isRead)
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


    private static List<string> Load(byte[] data)
    {
        try {
            var certs = new CertificateLoader().AddData(data, Password).LoadCertificates();
            return certs.Select(x => {
                using (x) {
                    return x.Thumbprint;
                }
            }).ToList();
        } catch (CryptographicException) {
            return [];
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
        var found = new CertificateFinder().AddSource(source).AsEnumerable().Select(x => {
            using (x.Certificate) {
                return x.Certificate.Thumbprint;
            }
        }).ToList();
        return (found, reported);
    }


    private static byte[] CreateFile(string content, X509Certificate2 cert)
    {
        var pem = cert.ExportCertificatePem() + "\n";
        var pkcs7 = new X509Certificate2Collection(cert).Export(X509ContentType.Pkcs7)!;
        var pfx = cert.Export(X509ContentType.Pkcs12, Password);
        //The trust settings OpenSSL appends to a certificate, here naming it "abc"
        byte[] trusted = [..cert.RawData, 0x30, 0x05, 0x0C, 0x03, (byte)'a', (byte)'b', (byte)'c'];
        byte[] garbage = [1, 2, 3];

        return content switch {
            "DER certificate" => cert.RawData,
            "DER certificate, then a newline" => [..cert.RawData, (byte)'\n'],
            "DER certificate, then a public key" => [..cert.RawData, ..cert.PublicKey.ExportSubjectPublicKeyInfo()],
            "DER certificate, then something unreadable" => [..cert.RawData, ..garbage],
            "DER certificate, cut short" => cert.RawData[..^10],
            "PEM certificate" => GetBytes(pem),
            "PEM certificate labelled X509 CERTIFICATE" => GetBytes(PemEncoding.WriteString("X509 CERTIFICATE", cert.RawData)),
            "PEM certificate labelled TRUSTED CERTIFICATE" => GetBytes(PemEncoding.WriteString("TRUSTED CERTIFICATE", trusted)),
            "PEM certificate labelled as something else" => GetBytes(PemEncoding.WriteString("SOMETHING", cert.RawData)),
            "PEM certificate beside a damaged one" => GetBytes(pem + DamagedBlock),
            "PEM certificate beside an unreadable X509 CERTIFICATE" => GetBytes(pem + PemEncoding.WriteString("X509 CERTIFICATE", garbage)),
            "PEM certificate beside an unreadable block of another kind" => GetBytes(pem + PemEncoding.WriteString("SOMETHING", garbage)),
            "PEM certificate beside a public key labelled CERTIFICATE" => GetBytes(pem + PemEncoding.WriteString("CERTIFICATE", cert.PublicKey.ExportSubjectPublicKeyInfo())),
            "PEM certificate beside a PKCS#7 message that holds none" => GetBytes(pem + PemEncoding.WriteString("CMS", CreateEnvelopedMessage())),
            "PKCS#7 message that holds none" => CreateEnvelopedMessage(),
            "DER PKCS#7" => pkcs7,
            "PEM PKCS#7" => GetBytes(PemEncoding.WriteString("PKCS7", pkcs7)),
            "PFX" => pfx,
            "PFX, then a newline" => [..pfx, (byte)'\n'],
            "PFX as PEM" => GetBytes(PemEncoding.WriteString("PKCS12", pfx)),
            "PFX with another password" => cert.Export(X509ContentType.Pkcs12, "another"),
            "PFX holding only a key" => CreateKeyOnlyPfx(),
            "Text" => GetBytes("not a certificate at all"),
            "Nothing" => [],
            _ => throw new ArgumentOutOfRangeException(nameof(content), content, null)
        };
    }


    private static byte[] GetBytes(string text)
        => Encoding.UTF8.GetBytes(text);


    /// <summary>A ContentInfo naming enveloped-data, which holds no certificates to read.</summary>
    private static byte[] CreateEnvelopedMessage()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            writer.WriteObjectIdentifier(Oids.Pkcs7Enveloped);
        }
        return writer.Encode();
    }


    private static byte[] CreateKeyOnlyPfx()
    {
        using var key = ECDsa.Create();
        var safe = new Pkcs12SafeContents();
        safe.AddKeyUnencrypted(key);
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsUnencrypted(safe);
        builder.SealWithMac(Password, HashAlgorithmName.SHA256, 1000);
        return builder.Encode();
    }


    private static X509Certificate2 CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=Agreement", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }
}
