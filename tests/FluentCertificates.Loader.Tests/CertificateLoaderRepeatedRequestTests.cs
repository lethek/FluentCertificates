using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>A signing request or revocation list that is there more than once is still one.</summary>
public class CertificateLoaderRepeatedRequestTests
{
    [Test]
    public async Task LoadRequestAndRevocationList_WithDerAndPemCopies_TakeThemForOne()
    {
        using var issuer = new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Issuer")).Create();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateBuilder().SetSubject(x => x.SetCommonName("Request")).SetKeyPair(key).CreateCertificateSigningRequest();
        var revocations = new X509CrlBuilder().SetIssuer(issuer).SetCrlNumber(1).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/request.csr"] = new(request.RawData),
            ["/certs/request.pem"] = new(request.ToPemString()),
            ["/certs/revoked.crl"] = new(revocations.RawData.ToArray()),
            ["/certs/revoked.pem"] = new(revocations.ToPemString())
        });
        CertificateLoader[] loaders = [
            new CertificateLoader(files).AddDirectory("/certs"),
            new CertificateLoader(files).AddFile("/certs/request.pem").AddFile("/certs/revoked.pem").AddDirectory("/certs")
        ];

        foreach (var loader in loaders) {
            var csr = loader.LoadCertificateSigningRequest();
            var csrAsync = await loader.LoadCertificateSigningRequestAsync();
            var crl = loader.LoadCertificateRevocationList();
            var crlAsync = await loader.LoadCertificateRevocationListAsync();

            await Assert.That(csr.RawData).IsEquivalentTo(request.RawData);
            await Assert.That(csrAsync.RawData).IsEquivalentTo(request.RawData);
            await Assert.That(crl.RawData.ToArray()).IsEquivalentTo(revocations.RawData.ToArray());
            await Assert.That(crlAsync.RawData.ToArray()).IsEquivalentTo(revocations.RawData.ToArray());
        }
    }


    [Test]
    public async Task LoadRequest_WithTwoDifferentOnesAndACopy_Throws()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var builder = new CertificateBuilder().SetKeyPair(key);
        var first = builder.SetSubject(x => x.SetCommonName("First")).CreateCertificateSigningRequest();
        var second = builder.SetSubject(x => x.SetCommonName("Second")).CreateCertificateSigningRequest();
        var loader = new CertificateLoader().AddPem(first.ToPemString()).AddData(first.RawData).AddPem(second.ToPemString());

        await Assert.That(() => loader.LoadCertificateSigningRequest()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("found several");
        await Assert.That(async () => await loader.LoadCertificateSigningRequestAsync()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("found several");
    }
}
