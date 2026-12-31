using System.Formats.Asn1;
using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FluentCertificates;

/// <summary>A search over a source finds what a load of it returns, and refuses what the load cannot read.</summary>
public class LoadSearchAgreementTests
{
    private const string Password = "hunter2";
    private const string DamagedBlock = "-----BEGIN CERTIFICATE-----\nM!I\n-----END CERTIFICATE-----\n";


    public enum Outcome
    {
        /// <summary>Both yield the certificate.</summary>
        Read,

        /// <summary>Both throw.</summary>
        Refused,

        /// <summary>There is no certificate to read, which fails a load and leaves a search with nothing.</summary>
        HoldsNone
    }


    [Test]
    [Arguments("DER certificate", Outcome.Read)]
    [Arguments("DER certificate, then a newline", Outcome.Read)]
    [Arguments("DER certificate, then a public key", Outcome.Read)]
    [Arguments("DER certificate, then something unreadable", Outcome.Refused)]
    [Arguments("DER certificate, cut short", Outcome.Refused)]
    [Arguments("PEM certificate", Outcome.Read)]
    [Arguments("PEM certificate labelled X509 CERTIFICATE", Outcome.Read)]
    [Arguments("PEM certificate labelled TRUSTED CERTIFICATE", Outcome.Read)]
    [Arguments("PEM certificate labelled as something else", Outcome.Read)]
    [Arguments("PEM certificate beside a damaged one", Outcome.Refused)]
    [Arguments("PEM certificate beside an unreadable X509 CERTIFICATE", Outcome.Refused)]
    [Arguments("PEM certificate beside an unreadable block of another kind", Outcome.Read)]
    [Arguments("PEM certificate beside a public key labelled CERTIFICATE", Outcome.Read)]
    [Arguments("PEM certificate beside a PKCS#7 message that holds none", Outcome.Read)]
    [Arguments("PKCS#7 message that holds none", Outcome.HoldsNone)]
    [Arguments("DER PKCS#7", Outcome.Read)]
    [Arguments("PEM PKCS#7", Outcome.Read)]
    [Arguments("PFX", Outcome.Read)]
    [Arguments("PFX, then a newline", Outcome.Read)]
    [Arguments("PFX as PEM", Outcome.Read)]
    [Arguments("PFX with another password", Outcome.Refused)]
    [Arguments("PFX holding only a key", Outcome.HoldsNone)]
    [Arguments("Text", Outcome.Refused)]
    [Arguments("Nothing", Outcome.Refused)]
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
