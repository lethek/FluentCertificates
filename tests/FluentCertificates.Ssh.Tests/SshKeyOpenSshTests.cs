using System.Security.Cryptography;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

/// <summary>OpenSSH's own private key format, <c>openssh-key-v1</c>, as OpenSSH's <c>PROTOCOL.key</c> describes it.</summary>
public class SshKeyOpenSshTests
{
    private const string Password = "openssh password";


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task ImportFromPem_ReadsBackAnOpenSshExport(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var original = create();

        using var imported = SshKey.ImportFromPem(original.ExportOpenSshPrivateKeyPem());

        await AssertSameKeyAsync(original, imported);
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task ImportFromEncryptedPem_ReadsBackAnEncryptedOpenSshExport(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var original = create();

        using var imported = SshKey.ImportFromEncryptedPem(original.ExportEncryptedOpenSshPrivateKeyPem(Password), Password);

        await AssertSameKeyAsync(original, imported);
    }


    [Test]
    public async Task ExportEncryptedOpenSshPrivateKeyPem_EncryptsAsSshKeygenDoes()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);

        var first = ReadFile(key.ExportEncryptedOpenSshPrivateKeyPem(Password));
        var second = ReadFile(key.ExportEncryptedOpenSshPrivateKeyPem(Password));

        await Assert.That(first.Cipher).IsEqualTo("aes256-ctr");
        await Assert.That(first.Kdf).IsEqualTo("bcrypt");
        await Assert.That(first.Salt.Length).IsEqualTo(16);
        //DEFAULT_ROUNDS in OpenSSH 10.6's sshkey.c
        await Assert.That(first.Rounds).IsEqualTo(32u);
        await Assert.That(first.KeyCount).IsEqualTo(1u);
        await Assert.That(first.PublicKey).IsEquivalentTo(key.PublicKey.Blob.ToArray());
        await Assert.That(first.PrivateSection.Length % 16).IsEqualTo(0);
        await Assert.That(second.Salt).IsNotEquivalentTo(first.Salt);
    }


    [Test]
    public async Task ExportOpenSshPrivateKeyPem_WritesAnUnencryptedSectionPaddedToEightBytes()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);

        var pem = key.ExportOpenSshPrivateKeyPem();
        var file = ReadFile(pem);

        //OpenSSH does not find the end marker without its line ending
        await Assert.That(pem).EndsWith("-----END OPENSSH PRIVATE KEY-----\n");
        await Assert.That(file.Cipher).IsEqualTo("none");
        await Assert.That(file.Kdf).IsEqualTo("none");
        await Assert.That(file.KdfOptions).IsEmpty();
        await Assert.That(file.PrivateSection.Length % 8).IsEqualTo(0);

        //check, check, key type, 32-byte public key, 64-byte private key, empty comment: 4+4+(4+11)+(4+32)+(4+64)+4 = 131, padded 1..5
        await Assert.That(file.PrivateSection.Length).IsEqualTo(136);
        await Assert.That(file.PrivateSection[^5..]).IsEquivalentTo(new byte[] { 1, 2, 3, 4, 5 });
    }


    [Test]
    public async Task ExportEncryptedOpenSshPrivateKeyPem_ThrowsForAnEmptyPassword()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);

        await Assert.That(() => key.ExportEncryptedOpenSshPrivateKeyPem("")).Throws<ArgumentException>();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ExportOpenSshPrivateKeyPem_RoundTripsAHybridKey(bool encrypted)
    {
#pragma warning disable FLUENTCERT001 // The hybrid key is the case under test
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var original = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
#pragma warning restore FLUENTCERT001

        using var imported = encrypted
            ? SshKey.ImportFromEncryptedPem(original.ExportEncryptedOpenSshPrivateKeyPem(Password), Password)
            : SshKey.ImportFromPem(original.ExportOpenSshPrivateKeyPem());

        await Assert.That(imported.PublicKey.Blob.ToArray()).IsEquivalentTo(original.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(original.Verify("data"u8, imported.Sign("data"u8))).IsTrue();
    }


    [Test]
    public async Task ImportFromEncryptedPem_ThrowsForTheWrongPassword()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var pem = key.ExportEncryptedOpenSshPrivateKeyPem(Password);

        await Assert.That(() => SshKey.ImportFromEncryptedPem(pem, "wrong password")).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportFromPem_ThrowsForAnEncryptedOpenSshKey()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var pem = key.ExportEncryptedOpenSshPrivateKeyPem(Password);

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<ArgumentException>();
    }


    [Test]
    public async Task ImportFromEncryptedPem_ThrowsForAnUnencryptedOpenSshKey()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var pem = key.ExportOpenSshPrivateKeyPem();

        await Assert.That(() => SshKey.ImportFromEncryptedPem(pem, Password)).Throws<ArgumentException>();
    }


    [Test]
    [Arguments("aes128-ctr", "bcrypt")]
    [Arguments("aes256-gcm@openssh.com", "bcrypt")]
    [Arguments("chacha20-poly1305@openssh.com", "bcrypt")]
    [Arguments("aes256-ctr", "scrypt")]
    public async Task ImportFromEncryptedPem_RefusesAnotherCipherOrKeyDerivation(string cipher, string kdf)
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var file = ReadFile(key.ExportEncryptedOpenSshPrivateKeyPem(Password));

        var pem = WriteFile(file with { Cipher = cipher, Kdf = kdf });

        await Assert.That(() => SshKey.ImportFromEncryptedPem(pem, Password)).Throws<NotSupportedException>();
    }


    [Test]
    public async Task ImportFromPem_RefusesAFileHoldingTwoKeys()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var file = ReadFile(key.ExportOpenSshPrivateKeyPem());

        var pem = WriteFile(file with { KeyCount = 2 });

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<NotSupportedException>();
    }


    [Test]
    public async Task ImportFromPem_ThrowsWhenThePrivateKeyDoesNotMatchThePublicKey()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var other = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var file = ReadFile(key.ExportOpenSshPrivateKeyPem());

        var pem = WriteFile(file with { PublicKey = other.PublicKey.Blob.ToArray() });

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<CryptographicException>();
    }


    [Test]
    [Arguments(0)]   //First check value
    [Arguments(4)]   //Second check value
    [Arguments(30)]  //Public key within the section
    [Arguments(70)]  //Private seed
    [Arguments(135)] //Last padding byte
    public async Task ImportFromPem_ThrowsForACorruptPrivateSection(int index)
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var file = ReadFile(key.ExportOpenSshPrivateKeyPem());
        var section = file.PrivateSection.ToArray();
        section[index] ^= 0x01;

        var pem = WriteFile(file with { PrivateSection = section });

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportFromEncryptedPem_ThrowsForACorruptEncryptedSection()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var file = ReadFile(key.ExportEncryptedOpenSshPrivateKeyPem(Password));
        var section = file.PrivateSection.ToArray();
        section[0] ^= 0x01;

        var pem = WriteFile(file with { PrivateSection = section });

        await Assert.That(() => SshKey.ImportFromEncryptedPem(pem, Password)).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportFromPem_ThrowsForATruncatedFile()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var exported = key.ExportOpenSshPrivateKeyPem();
        var data = Convert.FromBase64String(exported[PemEncoding.Find(exported).Base64Data]);

        var pem = PemEncoding.WriteString("OPENSSH PRIVATE KEY", data.AsSpan(0, data.Length - 20));

        await Assert.That(() => SshKey.ImportFromPem(pem)).Throws<CryptographicException>();
    }


    [Test]
    public async Task ImportFromPem_ReadsTheFirstOfAPkcs8AndAnOpenSshBlock()
    {
        using var first = SshKey.Create(SshKeyAlgorithm.ECDsaP256);
        using var second = SshKey.Create(SshKeyAlgorithm.Ed25519);

        using var openSshFirst = SshKey.ImportFromPem(first.ExportOpenSshPrivateKeyPem() + "\n" + second.ExportPkcs8PrivateKeyPem());
        using var pkcs8First = SshKey.ImportFromPem(second.ExportPkcs8PrivateKeyPem() + "\n" + first.ExportOpenSshPrivateKeyPem());

        await Assert.That(openSshFirst.PublicKey.ToString()).IsEqualTo(first.PublicKey.ToString());
        await Assert.That(pkcs8First.PublicKey.ToString()).IsEqualTo(second.PublicKey.ToString());
    }


    /// <summary>The fields of an <c>openssh-key-v1</c> file, with the bcrypt options split out when present.</summary>
    private sealed record OpenSshFile(
        string Cipher, string Kdf, byte[] KdfOptions, byte[] Salt, uint Rounds, uint KeyCount, byte[] PublicKey, byte[] PrivateSection);


    private static OpenSshFile ReadFile(string pem)
    {
        var fields = PemEncoding.Find(pem);
        if (pem[fields.Label] != "OPENSSH PRIVATE KEY") {
            throw new InvalidOperationException($"Unexpected PEM label {pem[fields.Label]}");
        }
        var reader = new SshReader(Convert.FromBase64String(pem[fields.Base64Data]));

        var magic = reader.ReadBytes(15).ToArray();
        if (!magic.AsSpan().SequenceEqual("openssh-key-v1\0"u8)) {
            throw new InvalidOperationException("Not an openssh-key-v1 file");
        }

        var cipher = reader.ReadUtf8String();
        var kdf = reader.ReadUtf8String();
        var kdfOptions = reader.ReadString().ToArray();
        var keyCount = reader.ReadUInt32();
        var publicKey = reader.ReadString().ToArray();
        var section = reader.ReadString().ToArray();

        byte[] salt = [];
        uint rounds = 0;
        if (kdfOptions.Length > 0) {
            var options = new SshReader(kdfOptions);
            salt = options.ReadString().ToArray();
            rounds = options.ReadUInt32();
        }

        return new OpenSshFile(cipher, kdf, kdfOptions, salt, rounds, keyCount, publicKey, section);
    }


    private static string WriteFile(OpenSshFile file)
    {
        var writer = new SshWriter();
        writer.WriteRaw("openssh-key-v1\0"u8);
        writer.WriteString(file.Cipher);
        writer.WriteString(file.Kdf);
        writer.WriteString(file.KdfOptions);
        writer.WriteUInt32(file.KeyCount);
        for (var i = 0; i < Math.Max(file.KeyCount, 1); i++) {
            writer.WriteString(file.PublicKey);
        }
        writer.WriteString(file.PrivateSection);
        return PemEncoding.WriteString("OPENSSH PRIVATE KEY", writer.GetBytes());
    }


    private static async Task AssertSameKeyAsync(SshKey original, SshKey imported)
    {
        await Assert.That(imported.PublicKey.ToString()).IsEqualTo(original.PublicKey.ToString());
        await Assert.That(original.Verify("data"u8, imported.Sign("data"u8))).IsTrue();
    }
}
