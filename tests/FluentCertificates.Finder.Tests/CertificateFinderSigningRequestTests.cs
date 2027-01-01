using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Text;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

public class CertificateFinderSigningRequestTests
{
    [Test]
    public async Task LoadCertificateSigningRequest_ReadsPemAndDerFromEverySource()
    {
        var original = CreateRequest("Example");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["csr.pem"] = new(original.ToPemString()),
            ["csr.der"] = new(original.RawData)
        });
        CertificateFinder[] finders = [
            new CertificateFinder(files).AddFile("csr.pem"),
            new CertificateFinder(files).AddFile("csr.der"),
            new CertificateFinder().AddPem(original.ToPemString()),
            new CertificateFinder().AddPem(PemEncoding.WriteString("NEW CERTIFICATE REQUEST", original.RawData)),
            new CertificateFinder().AddData(original.RawData),
            new CertificateFinder().AddData(Encoding.ASCII.GetBytes(original.ToPemString()))
        ];

        foreach (var finder in finders) {
            var csr = finder.LoadCertificateSigningRequest();

            await Assert.That(csr.RawData).IsEquivalentTo(original.RawData, CollectionOrdering.Matching);
            await Assert.That(csr.CertificateRequest.SubjectName.Name).IsEqualTo("CN=Example");
        }
    }


    [Test]
    public async Task LoadCertificateSigningRequest_WithNone_SaysWhatEachInputHolds()
    {
        using var cert = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).Create();
        var finder = new CertificateFinder().AddPem(cert.ExportCertificatePem()).AddData([1, 2, 3]);

        await Assert.That(() => finder.LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>().WithMessage(
            "Expected a certificate signing request, but the PEM text holds a certificate, the data holds nothing recognisable.");
        await Assert.That(() => new CertificateFinder().LoadCertificateSigningRequest()).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task LoadCertificateSigningRequest_WithSeveral_SaysWhereTheyAre()
    {
        var first = CreateRequest("First").ToPemString();
        var second = CreateRequest("Second");
        var finder = new CertificateFinder().AddPem(first + "\n" + second.ToPemString()).AddData(CreateRequest("Third").RawData);

        await Assert.That(() => finder.LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected one certificate signing request, but found several: 2 in the PEM text, 1 in the data.");
    }


    [Test]
    public async Task LoadCertificateSigningRequest_ThatIsMalformed_NamesTheInput()
    {
        var der = CreateRequest("Example").RawData;
        der[^1] ^= 0xFF;

        await Assert.That(() => new CertificateFinder().AddData(der).LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>()
            .WithMessageMatching("Could not read the certificate signing request in the data: *");
    }


    [Test]
    [Arguments("CERTIFICATE REQUEST")]
    [Arguments("NEW CERTIFICATE REQUEST")]
    public async Task LoadCertificateSigningRequest_WithAnUnrecognisableBlock_DoesNotSettleForAnother(string label)
    {
        var damaged = PemEncoding.WriteString(label, [1, 2, 3]);
        var good = CreateRequest("Example").ToPemString();

        foreach (var pem in new[] { damaged, damaged + "\n" + good, good + "\n" + damaged }) {
            await Assert.That(() => new CertificateFinder().AddPem(pem).LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>()
                .WithMessageMatching($"The {label} block on line * in the PEM text is not in a format that can be read.");
        }
    }


    [Test]
    public async Task LoadCertificateSigningRequest_WithABlockThatIsNotValidPem_SaysItIsDamaged()
    {
        var pem = CreateRequest("Example").ToPemString();
        string[] damaged = [
            pem.Replace("MI", "!!"),
            pem[..(pem.Length / 2)],
            pem.Replace("END CERTIFICATE REQUEST", "END CERTIFICATE")
        ];

        foreach (var text in damaged.SelectMany(x => new[] { x, x + "\n" + pem, pem + "\n" + x })) {
            await Assert.That(() => new CertificateFinder().AddPem(text).LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>()
                .WithMessageMatching("The CERTIFICATE REQUEST block on line * in the PEM text is damaged.");
        }
    }


    private static CertificateSigningRequest CreateRequest(string commonName)
    {
        using var keys = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateBuilder().SetSubject(x => x.SetCommonName(commonName)).SetKeyPair(keys).CreateCertificateSigningRequest();
    }
}
