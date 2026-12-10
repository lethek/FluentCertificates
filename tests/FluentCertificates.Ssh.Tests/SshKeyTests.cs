using System.Security.Cryptography;
using System.Text;

namespace FluentCertificates;

public class SshKeyTests
{
    public static IEnumerable<Func<(Func<SshKey> Create, string KeyType, string SignatureFormat)>> Keys()
    {
        yield return () => (() => SshKey.Create(KeyAlgorithm.RSA(2048)), "ssh-rsa", "rsa-sha2-512");
        yield return () => (() => SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256)), "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256");
        yield return () => (() => SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP384)), "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384");
        yield return () => (() => SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP521)), "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521");
        yield return () => (SshKey.CreateEd25519, "ssh-ed25519", "ssh-ed25519");
    }


    [Test]
    [MethodDataSource(nameof(Keys))]
    public async Task Create_ProducesAKeyOfTheRequestedType(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();

        await Assert.That(key.PublicKey.KeyType).IsEqualTo(keyType);
        await Assert.That(SshPublicKey.Parse(key.PublicKey.ToString()).Blob.ToArray()).IsEquivalentTo(key.PublicKey.Blob.ToArray());
    }


    [Test]
    [MethodDataSource(nameof(Keys))]
    public async Task Sign_ProducesASignatureThePublicKeyVerifies(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        var data = Encoding.UTF8.GetBytes("data to sign");

        var signature = key.Sign(data);

        await Assert.That(ReadSignatureFormat(signature)).IsEqualTo(signatureFormat);
        await Assert.That(key.Verify(data, signature)).IsTrue();
        await Assert.That(key.PublicKey.Verify(data, signature)).IsTrue();
        await Assert.That(key.Verify("other data"u8, signature)).IsFalse();
    }


    [Test]
    [Arguments("SHA256", "rsa-sha2-256")]
    [Arguments("SHA512", "rsa-sha2-512")]
    public async Task Sign_WithAnRsaHash_UsesTheMatchingRsaSha2Format(string hash, string signatureFormat)
    {
        using var key = SshKey.Create(KeyAlgorithm.RSA(2048));

        var signature = key.Sign("data"u8, new HashAlgorithmName(hash));

        await Assert.That(ReadSignatureFormat(signature)).IsEqualTo(signatureFormat);
        await Assert.That(key.Verify("data"u8, signature)).IsTrue();
    }


    /// <summary><c>ssh-rsa</c> signatures use SHA-1, which the package never produces.</summary>
    [Test]
    [Arguments("SHA1")]
    [Arguments("SHA384")]
    public async Task Sign_WithAnRsaHashOtherThanSha256OrSha512_Throws(string hash)
    {
        using var key = SshKey.Create(KeyAlgorithm.RSA(2048));

        await Assert.That(() => key.Sign("data"u8, new HashAlgorithmName(hash))).Throws<ArgumentException>();
    }


    [Test]
    public async Task Sign_WithAnRsaHash_ThrowsForANonRsaKey()
    {
        using var key = SshKey.CreateEd25519();

        await Assert.That(() => key.Sign("data"u8, HashAlgorithmName.SHA256)).Throws<InvalidOperationException>();
    }


    [Test]
    public async Task Verify_RefusesASha1SshRsaSignature()
    {
        using var rsa = RSA.Create(2048);
        using var key = new SshKey(new CertificateKey(rsa));
        var data = "data"u8.ToArray();

        var writer = new SshWriter();
        writer.WriteString("ssh-rsa");
        writer.WriteString(rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));

        await Assert.That(key.Verify(data, writer.GetBytes())).IsFalse();
    }


    [Test]
    public async Task Verify_RefusesASignatureFromAnotherKeyType()
    {
        using var p256 = SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256));
        using var p384 = SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP384));

        await Assert.That(p384.Verify("data"u8, p256.Sign("data"u8))).IsFalse();
    }


    [Test]
    [Arguments(new byte[0])]
    [Arguments(new byte[] { 0, 0, 0, 0xff })]
    public async Task Verify_ReturnsFalseForAMalformedSignature(byte[] signature)
    {
        using var key = SshKey.CreateEd25519();

        await Assert.That(key.Verify("data"u8, signature)).IsFalse();
    }


    [Test]
    public async Task Create_RefusesAnUnsupportedAlgorithm()
    {
        await Assert.That(() => SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.brainpoolP256r1))).Throws<NotSupportedException>();
        await Assert.That(() => SshKey.Create(KeyAlgorithm.ECDiffieHellman())).Throws<NotSupportedException>();
    }


    [Test]
    public async Task Constructor_RefusesAKeyThatCannotSign()
    {
        using var ecdh = new CertificateKey(ECDiffieHellman.Create());

        await Assert.That(() => new SshKey(ecdh)).Throws<NotSupportedException>();
    }


    [Test]
    public async Task Constructor_WrapsACallerKeyWithTheSamePublicKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var parameters = ecdsa.ExportParameters(false);

        using var key = new SshKey(new CertificateKey(ecdsa));

        var reader = new SshReader(key.PublicKey.Blob.Span);
        reader.ReadString();
        reader.ReadString();
        var point = reader.ReadString().ToArray();
        await Assert.That(point).IsEquivalentTo((byte[])[0x04, ..parameters.Q.X!, ..parameters.Q.Y!]);
    }


    /// <summary>An <see cref="SshKey"/> owns the key it wraps, as <see cref="CertificateKey"/> does.</summary>
    [Test]
    public async Task Dispose_DisposesTheWrappedKey()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        new SshKey(new CertificateKey(ecdsa)).Dispose();

        await Assert.That(() => ecdsa.ExportParameters(false)).Throws<ObjectDisposedException>();
    }


    private static string ReadSignatureFormat(byte[] signature)
    {
        var reader = new SshReader(signature);
        return reader.ReadUtf8String();
    }
}
