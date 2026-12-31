using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// Anything shaped like a SubjectPublicKeyInfo is taken for a public key, and one that cannot be decoded only matters
/// to a load that wants public keys.
/// </summary>
public class CertificateLoaderUndecodablePublicKeyTests
{
    /// <summary>A sequence and a bit string, where the sequence does not open with an object identifier.</summary>
    private static readonly byte[] Undecodable = [0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x01, 0x03, 0x01, 0x00];


    [Test]
    [Arguments("PUBLIC KEY")]
    [Arguments("SOMETHING ELSE")]
    public async Task Load_OfCertificatesAndPrivateKeys_PassesOverAnUndecodablePublicKey(string label)
    {
        using var cert = new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Example")).Create();
        using var key = cert.GetPrivateKey();
        var text = string.Join("\n", cert.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem(), new string(PemEncoding.Write(label, Undecodable)));
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/certs/a.pem"] = new(text) });
        var failures = new List<Exception>();
        var directory = new CertificateLoader(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (_, ex) => failures.Add(ex) });

        foreach (var loader in new[] { new CertificateLoader().AddPem(text), directory }) {
            using var one = loader.LoadCertificateWithPrivateKey();
            var all = loader.LoadCertificates();
            using var privateKey = loader.LoadPrivateKey();
            var found = loader.FindCertificates().ToList();

            await Assert.That(one.HasPrivateKey).IsTrue();
            await Assert.That(all).HasSingleItem();
            await Assert.That(privateKey.HasPrivateKey).IsTrue();
            await Assert.That(found.Single().Certificate.HasPrivateKey).IsTrue();
        }
        await Assert.That(failures).IsEmpty();
    }


    [Test]
    public async Task LoadKey_WithAnUndecodablePublicKey_Throws()
    {
        var loader = new CertificateLoader().AddPem(new string(PemEncoding.Write("PUBLIC KEY", Undecodable)));

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("Could not read the public key in the PEM text");
    }
}
