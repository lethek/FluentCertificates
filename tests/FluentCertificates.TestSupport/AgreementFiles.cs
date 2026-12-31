using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FluentCertificates;

/// <summary>The files that loading and searching have to agree on.</summary>
public static class AgreementFiles
{
    public const string Password = "hunter2";
    public const string DamagedBlock = "-----BEGIN CERTIFICATE-----\nM!I\n-----END CERTIFICATE-----\n";


    public enum Outcome
    {
        /// <summary>Both yield the certificate.</summary>
        Read,

        /// <summary>Both throw.</summary>
        Refused,

        /// <summary>There is no certificate to read, which fails a load and leaves a search with nothing.</summary>
        HoldsNone
    }


    /// <summary>Each kind of content <see cref="CreateFile"/> makes, with what reading it does.</summary>
    public static IEnumerable<(string Content, Outcome Outcome)> GetCases()
    {
        yield return ("DER certificate", Outcome.Read);
        yield return ("DER certificate, then a newline", Outcome.Read);
        yield return ("DER certificate, then a public key", Outcome.Read);
        yield return ("DER certificate, then something unreadable", Outcome.Refused);
        yield return ("DER certificate, cut short", Outcome.Refused);
        yield return ("PEM certificate", Outcome.Read);
        yield return ("PEM certificate labelled X509 CERTIFICATE", Outcome.Read);
        yield return ("PEM certificate labelled TRUSTED CERTIFICATE", Outcome.Read);
        yield return ("PEM certificate labelled as something else", Outcome.Read);
        yield return ("PEM certificate beside a damaged one", Outcome.Refused);
        yield return ("PEM certificate beside an unreadable X509 CERTIFICATE", Outcome.Refused);
        yield return ("PEM certificate beside an unreadable block of another kind", Outcome.Read);
        yield return ("PEM certificate beside a public key labelled CERTIFICATE", Outcome.Read);
        yield return ("PEM certificate beside a PKCS#7 message that holds none", Outcome.Read);
        yield return ("PKCS#7 message that holds none", Outcome.HoldsNone);
        yield return ("DER PKCS#7", Outcome.Read);
        yield return ("PEM PKCS#7", Outcome.Read);
        yield return ("PFX", Outcome.Read);
        yield return ("PFX, then a newline", Outcome.Read);
        yield return ("PFX as PEM", Outcome.Read);
        yield return ("PFX with another password", Outcome.Refused);
        yield return ("PFX holding only a key", Outcome.HoldsNone);
        yield return ("Text", Outcome.Refused);
        yield return ("Nothing", Outcome.Refused);
    }


    public static List<string> Load(byte[] data)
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


    public static byte[] CreateFile(string content, X509Certificate2 cert)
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


    public static byte[] GetBytes(string text)
        => Encoding.UTF8.GetBytes(text);


    /// <summary>A ContentInfo naming enveloped-data, which holds no certificates to read.</summary>
    public static byte[] CreateEnvelopedMessage()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            writer.WriteObjectIdentifier(Oids.Pkcs7Enveloped);
        }
        return writer.Encode();
    }


    public static byte[] CreateKeyOnlyPfx()
    {
        using var key = ECDsa.Create();
        var safe = new Pkcs12SafeContents();
        safe.AddKeyUnencrypted(key);
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsUnencrypted(safe);
        builder.SealWithMac(Password, HashAlgorithmName.SHA256, 1000);
        return builder.Encode();
    }


    public static X509Certificate2 CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=Agreement", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }
}
