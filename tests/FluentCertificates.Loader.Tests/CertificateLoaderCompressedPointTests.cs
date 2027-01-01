using System.IO.Abstractions.TestingHelpers;
using System.Runtime.Versioning;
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


    [Test]
    [MatrixDataSource]
    public async Task LoadKey_WithACompressedPublicKey_ReadsIt(
        [Matrix("nistP256", "nistP384", "nistP521")] string curve,
        [Matrix(KeyAlgorithmFamily.ECDsa, KeyAlgorithmFamily.ECDiffieHellman)] KeyAlgorithmFamily family,
        [Matrix(false, true)] bool pem)
    {
        using var key = ECDsa.Create(ECCurve.CreateFromFriendlyName(curve));
        var loader = AddPublicKey(new CertificateLoader(), Compress(key), pem);

        using var loaded = loader.LoadKey(family);

        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(loaded.Family).IsEqualTo(family);
        await Assert.That(loaded.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo())).IsTrue();
    }


    [Test]
    [MatrixDataSource]
    public async Task LoadPrivateKey_BesideItsCompressedPublicKey_LoadsIt(
        [Matrix(KeyAlgorithmFamily.ECDsa, KeyAlgorithmFamily.ECDiffieHellman)] KeyAlgorithmFamily family)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var loader = AddPublicKey(new CertificateLoader().AddPem(key.ExportPkcs8PrivateKeyPem()), Compress(key), pem: true);

        using var privateKey = loader.LoadPrivateKey(family);
        using var either = loader.LoadKey(family);
        using var cert = CreateCertificate(key, keyAgreement: false);
        var found = loader.AddPem(cert.ExportCertificatePem()).FindCertificates().ToList();

        await Assert.That(privateKey.HasPrivateKey).IsTrue();
        await Assert.That(either.HasPrivateKey).IsTrue();
        await Assert.That(found.Single().Certificate.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task LoadPrivateKey_BesideAnotherKeysCompressedPublicKey_Throws()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var loader = AddPublicKey(new CertificateLoader().AddPem(key.ExportPkcs8PrivateKeyPem()), Compress(other), pem: true);

        await Assert.That(() => loader.LoadPrivateKey()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("do not belong together");
        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("do not belong together");
    }


    [Test]
    [MatrixDataSource]
    public async Task LoadKey_WithAnInvalidCompressedPoint_Throws(
        [Matrix(KeyAlgorithmFamily.ECDsa, KeyAlgorithmFamily.ECDiffieHellman)] KeyAlgorithmFamily family)
    {
        //No point of P-256 has this x coordinate, as it is larger than the field's prime
        var spki = CreateSubjectPublicKeyInfo([2, .. Enumerable.Repeat((byte)0xFF, 32)]);
        var loader = AddPublicKey(new CertificateLoader(), spki, pem: true);

        await Assert.That(() => loader.LoadKey(family)).ThrowsExactly<CryptographicException>()
            .WithMessage($"Could not read the ECDsa public key in the PEM text: {GetImportError(spki)}");
    }


    [Test]
    public async Task IsIssuedBy_AnIssuerWithACompressedPoint_VerifiesTheSignature()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        //Both are self-signed under one name, so only the signature tells them apart
        using var cert = CreateCertificate(key, keyAgreement: false);
        using var stranger = CreateCertificate(other, keyAgreement: false);

        await Assert.That(cert.IsIssuedBy(cert, verifySignature: true)).IsTrue();
        await Assert.That(cert.IsIssuedBy(stranger, verifySignature: true)).IsFalse();
    }


    [Test]
    public async Task LoadKey_WithAPointOffTheCurve_Throws()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = key.ExportParameters(false).Q;
        var y = (byte[])q.Y!.Clone();
        y[^1] ^= 1;
        var loader = new CertificateLoader().AddData(CreateSubjectPublicKeyInfo([4, .. q.X!, .. y]));

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("Could not read the ECDsa public key");
    }


    /// <summary>Windows has no curve over a binary field.</summary>
    [Test]
    [UnsupportedOSPlatform("windows")]
    public async Task LoadKey_WithAnInvalidCompressedPointOnABinaryCurve_Throws()
    {
        //sect283k1, on which no point has x = 6
        var spki = new PublicKey(
                new Oid("1.2.840.10045.2.1"),
                new AsnEncodedData(Convert.FromHexString("06052B81040010")),
                new AsnEncodedData([2, .. new byte[35], 6]))
            .ExportSubjectPublicKeyInfo();
        var loader = new CertificateLoader().AddData(spki);

        await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>();
    }


    private static CertificateLoader AddPublicKey(CertificateLoader loader, byte[] spki, bool pem)
        => pem ? loader.AddPem(new string(PemEncoding.Write("PUBLIC KEY", spki))) : loader.AddData(spki);


    private static byte[] Compress(ECDsa key)
    {
        var parameters = key.ExportParameters(false);
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
        return new PublicKey(publicKey.Oid, publicKey.EncodedParameters,
                new AsnEncodedData([(byte)(2 + (parameters.Q.Y![^1] & 1)), .. parameters.Q.X!]))
            .ExportSubjectPublicKeyInfo();
    }


    private static byte[] CreateSubjectPublicKeyInfo(byte[] point)
        => new PublicKey(
                new Oid("1.2.840.10045.2.1"),
                new AsnEncodedData(Convert.FromHexString("06082A8648CE3D030107")),
                new AsnEncodedData(point))
            .ExportSubjectPublicKeyInfo();


    /// <summary>What the platform says when it refuses the key itself.</summary>
    private static string GetImportError(byte[] spki)
    {
        using var key = ECDsa.Create();
        try {
            key.ImportSubjectPublicKeyInfo(spki, out _);
            return "";
        } catch (CryptographicException ex) {
            return ex.Message;
        }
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
