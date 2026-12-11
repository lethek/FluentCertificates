namespace FluentCertificates;

public class SshKeyAlgorithmTests
{
    public static IEnumerable<Func<(SshKeyAlgorithm Algorithm, string KeyType)>> Algorithms()
    {
        yield return () => (SshKeyAlgorithm.Ed25519, "ssh-ed25519");
        yield return () => (SshKeyAlgorithm.ECDsaP256, "ecdsa-sha2-nistp256");
        yield return () => (SshKeyAlgorithm.ECDsaP384, "ecdsa-sha2-nistp384");
        yield return () => (SshKeyAlgorithm.ECDsaP521, "ecdsa-sha2-nistp521");
        yield return () => (SshKeyAlgorithm.RSA(2048), "ssh-rsa");
    }


    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task KeyType_IsTheSshKeyTypeOfTheKeysItCreates(SshKeyAlgorithm algorithm, string keyType)
    {
        using var key = SshKey.Create(algorithm);

        await Assert.That(algorithm.KeyType).IsEqualTo(keyType);
        await Assert.That(key.PublicKey.KeyType).IsEqualTo(keyType);
    }


    [Test]
    [MethodDataSource(nameof(Algorithms))]
    public async Task IsSupported_IsTrueForTheClassicalAlgorithms(SshKeyAlgorithm algorithm, string keyType)
        => await Assert.That(algorithm.IsSupported).IsTrue();


    [Test]
    public async Task IsSupported_ForTheHybrid_FollowsMLDsa44()
    {
#pragma warning disable FLUENTCERT001 // The hybrid is the case under test
        await Assert.That(SshKeyAlgorithm.MLDsa44WithEd25519.IsSupported).IsEqualTo(KeyAlgorithm.MLDsa44.IsSupported);
#pragma warning restore FLUENTCERT001
    }


    [Test]
    public async Task RSA_DefaultsTo4096Bits()
        => await Assert.That(SshKeyAlgorithm.RSA().KeyLength).IsEqualTo(4096);


    [Test]
    public async Task RSA_CreatesAKeyOfTheRequestedLength()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.RSA(3072));

        await Assert.That(ReadRsaModulusBits(key.PublicKey)).IsEqualTo(3072);
    }


    [Test]
    public async Task RSA_RefusesALengthThatIsNotPositive()
        => await Assert.That(() => SshKeyAlgorithm.RSA(0)).Throws<ArgumentOutOfRangeException>();


    [Test]
    public async Task KeyLength_IsNullForAlgorithmsWithoutOne()
    {
        await Assert.That(SshKeyAlgorithm.Ed25519.KeyLength).IsNull();
        await Assert.That(SshKeyAlgorithm.ECDsaP384.KeyLength).IsNull();
    }


    [Test]
    public async Task Equals_ComparesKeyTypeAndLength()
    {
        await Assert.That(SshKeyAlgorithm.RSA(2048)).IsEqualTo(SshKeyAlgorithm.RSA(2048));
        await Assert.That(SshKeyAlgorithm.RSA(2048)).IsNotEqualTo(SshKeyAlgorithm.RSA(3072));
    }


    private static int ReadRsaModulusBits(SshPublicKey key)
    {
        var reader = new SshReader(key.Blob.Span);
        reader.ReadString();
        reader.ReadMPInt();
        return (int)reader.ReadMPInt().GetBitLength();
    }
}
