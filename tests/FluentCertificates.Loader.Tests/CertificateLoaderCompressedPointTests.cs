using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>A certificate may write its elliptic-curve point compressed, which is still the same key.</summary>
public class CertificateLoaderCompressedPointTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Load_WithACompressedPointInTheCertificate_AttachesItsKey(bool keyAgreement)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = CreateCertificate(key, keyAgreement);
        var certPem = cert.ExportCertificatePem();
        var keyPem = key.ExportPkcs8PrivateKeyPem();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pem"] = new(certPem),
            ["/certs/a.key"] = new(keyPem)
        });
        var loader = new CertificateLoader().AddPem(certPem).AddPem(keyPem);

        using var one = loader.LoadCertificateWithPrivateKey();
        var all = loader.LoadCertificates();
        var named = loader.FindCertificates().ToList();
        var discovered = new CertificateLoader(files).AddDirectory("/certs").FindCertificates().ToList();

        await Assert.That(one.HasPrivateKey).IsTrue();
        await Assert.That(all.Single().HasPrivateKey).IsTrue();
        await Assert.That(named.Single().Certificate.HasPrivateKey).IsTrue();
        await Assert.That(discovered.Single().Certificate.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task Load_WithACompressedPointThatIsNotTheKeys_RefusesTheKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = CreateCertificate(key, keyAgreement: false, flipPoint: true);
        var loader = new CertificateLoader().AddPem(cert.ExportCertificatePem()).AddPem(key.ExportPkcs8PrivateKeyPem());

        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("does not belong");
    }


    /// <param name="key">Signs the certificate, and holds the point it names.</param>
    /// <param name="keyAgreement">Whether the certificate is for ECDH rather than ECDSA.</param>
    /// <param name="flipPoint">Whether to name the other point with the same x coordinate, which is another key's.</param>
    private static X509Certificate2 CreateCertificate(ECDsa key, bool keyAgreement, bool flipPoint = false)
    {
        var q = key.ExportParameters(false).Q;
        var prefix = 2 + ((q.Y![^1] ^ (flipPoint ? 1 : 0)) & 1);
        var publicKey = new PublicKey(
            new Oid("1.2.840.10045.2.1"),
            new AsnEncodedData(Convert.FromHexString("06082A8648CE3D030107")),
            new AsnEncodedData([(byte)prefix, .. q.X!]));
        var name = new X500DistinguishedName("CN=Compressed");
        var request = new CertificateRequest(name, publicKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            keyAgreement ? X509KeyUsageFlags.KeyAgreement : X509KeyUsageFlags.DigitalSignature, true));
        return request.Create(name, X509SignatureGenerator.CreateForECDsa(key),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
    }
}
