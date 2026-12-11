using System.Security.Cryptography;

namespace FluentCertificates;

public class SshKeyPemTests
{
    private const string Password = "pem password";


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task ImportFromPem_ReadsBackAnExportedKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var original = create();

        using var imported = SshKey.ImportFromPem(original.ExportPkcs8PrivateKeyPem());

        await AssertSameKeyAsync(original, imported);
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task ImportFromEncryptedPem_ReadsBackAnExportedKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var original = create();
        var pem = original.ExportEncryptedPkcs8PrivateKeyPem(Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));

        using var imported = SshKey.ImportFromEncryptedPem(pem, Password);

        await AssertSameKeyAsync(original, imported);
    }


    [Test]
    public async Task ImportFromEncryptedPem_ThrowsForTheWrongPassword()
    {
        using var original = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var pem = original.ExportEncryptedPkcs8PrivateKeyPem(Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));

        await Assert.That(() => SshKey.ImportFromEncryptedPem(pem, "wrong password")).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportFromPem_SkipsOtherBlocksBeforeThePrivateKey()
    {
        using var original = SshKey.Create(SshKeyAlgorithm.ECDsaP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = other.ExportSubjectPublicKeyInfoPem() + "\n" + original.ExportPkcs8PrivateKeyPem();

        using var imported = SshKey.ImportFromPem(pem);

        await AssertSameKeyAsync(original, imported);
    }


    [Test]
    public async Task ImportFromPem_ThrowsForAnEncryptedKey()
    {
        using var original = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var pem = original.ExportEncryptedPkcs8PrivateKeyPem(Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<ArgumentException>();
    }


    [Test]
    public async Task ImportFromEncryptedPem_ThrowsForAnUnencryptedKey()
    {
        using var original = SshKey.Create(SshKeyAlgorithm.Ed25519);

        await Assert.That(() => SshKey.ImportFromEncryptedPem(original.ExportPkcs8PrivateKeyPem(), Password)).Throws<ArgumentException>();
    }


    [Test]
    public async Task ImportFromPem_ThrowsForAKeyOnACurveSshDoesNotSupport()
    {
        using var key = ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.33"));

        await Assert.That(() => SshKey.ImportFromPem(key.ExportPkcs8PrivateKeyPem())).Throws<NotSupportedException>();
    }


    [Test]
    public async Task ImportFromPem_ThrowsForAMalformedKey()
    {
        var pem = PemEncoding.WriteString("PRIVATE KEY", [0x30, 0x03, 0x02, 0x01, 0x00]);

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<CryptographicException>();
    }


    private static async Task AssertSameKeyAsync(SshKey original, SshKey imported)
    {
        await Assert.That(imported.PublicKey.ToString()).IsEqualTo(original.PublicKey.ToString());
        await Assert.That(original.Verify("data"u8, imported.Sign("data"u8))).IsTrue();
    }
}
