using System.Formats.Asn1;
using System.IO.Abstractions.TestingHelpers;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

public class CertificateLoaderRevocationListTests
{
    [Test]
    public async Task LoadCertificateRevocationList_ReadsPemAndDerFromEverySource()
    {
        using var ca = CreateCa();
        var original = CreateCrl(ca);
        var der = original.RawData.ToArray();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["ca.crl.pem"] = new(original.ToPemString()),
            ["ca.crl"] = new(der)
        });
        CertificateLoader[] loaders = [
            new CertificateLoader(files).AddFile("ca.crl.pem"),
            new CertificateLoader(files).AddFile("ca.crl"),
            new CertificateLoader().AddPem(original.ToPemString()),
            new CertificateLoader().AddData(der),
            new CertificateLoader().AddData(Encoding.ASCII.GetBytes(original.ToPemString()))
        ];

        foreach (var loader in loaders) {
            var crl = loader.LoadCertificateRevocationList();

            await Assert.That(crl.RawData.ToArray()).IsEquivalentTo(der, CollectionOrdering.Matching);
            await Assert.That(crl.CrlNumber).IsEqualTo((BigInteger?)3);
            //Checked against the bytes the CRL kept, so it fails if the load cleared them
            await Assert.That(crl.VerifySignature(ca)).IsTrue();
        }
    }


    [Test]
    public async Task LoadCertificateRevocationList_WithNoneOrSeveral_SaysWhatWasFound()
    {
        using var ca = CreateCa();
        using var otherCa = CreateCa();
        var none = new CertificateLoader().AddPem(ca.ExportCertificatePem());
        var several = none.AddData(CreateCrl(ca).RawData.ToArray()).AddData(CreateCrl(otherCa).RawData.ToArray());

        await Assert.That(() => none.LoadCertificateRevocationList()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a certificate revocation list, but the PEM text holds a certificate.");
        await Assert.That(() => several.LoadCertificateRevocationList()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected one certificate revocation list, but found several: 1 in the data, 1 in the data #2.");
        await Assert.That(() => new CertificateLoader().LoadCertificateRevocationList()).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task LoadCertificateRevocationList_ThatIsDamaged_NamesTheInput()
    {
        using var ca = CreateCa();
        var crl = CreateCrl(ca);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            //The signature algorithm outside the signed part is emptied, which leaves the shape of a CRL
            ["malformed.crl"] = new(EmptyOuterAlgorithm(crl.RawData)),
            ["unrecognised.pem"] = new(PemEncoding.WriteString("X509 CRL", [1, 2, 3]) + "\n" + crl.ToPemString()),
            ["cut-short.pem"] = new(crl.ToPemString()[..100]),
            ["beside.pem"] = new("one\ntwo\n" + crl.ToPemString()[..100] + "\n" + crl.ToPemString())
        });
        (string Path, string Message)[] cases = [
            ("malformed.crl", "Could not read the certificate revocation list in malformed.crl: The data is not a well-formed certificate revocation list"),
            ("unrecognised.pem", "The X509 CRL block on line 1 in unrecognised.pem is not in a format that can be read."),
            ("cut-short.pem", "The X509 CRL block on line 1 in cut-short.pem is damaged."),
            ("beside.pem", "The X509 CRL block on line 3 in beside.pem is damaged.")
        ];

        foreach (var (path, message) in cases) {
            await Assert.That(() => new CertificateLoader(files).AddFile(path).LoadCertificateRevocationList())
                .ThrowsExactly<CryptographicException>().WithMessage(message);
        }
    }


    private static byte[] EmptyOuterAlgorithm(ReadOnlyMemory<byte> crl)
    {
        var reader = new AsnReader(crl, AsnEncodingRules.DER).ReadSequence();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
            reader.ReadEncodedValue();
            using (writer.PushSequence()) { }
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        }
        return writer.Encode();
    }


    private static X509Certificate2 CreateCa()
        => new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Example CA")).Create();


    private static CertificateRevocationList CreateCrl(X509Certificate2 ca)
        => new X509CrlBuilder().SetIssuer(ca).SetCrlNumber(3).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
}
