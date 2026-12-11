using System.Security.Cryptography;

namespace FluentCertificates;

public class SshKrlBuilderTests
{
    [Test]
    public async Task Create_RevokingASerial_RevokesThatCertificateFromThatCaOnly()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var otherCa = SshKey.Create(SshKeyAlgorithm.Ed25519);

        var krl = new SshKrlBuilder()
            .AddRevokedSerial(ca.PublicKey, 5)
            .Create();

        using var revoked = IssueCertificate(ca, serial: 5);
        using var otherSerial = IssueCertificate(ca, serial: 6);
        using var otherIssuer = IssueCertificate(otherCa, serial: 5);

        await Assert.That(krl.IsRevoked(revoked)).IsTrue();
        await Assert.That(krl.IsRevoked(otherSerial)).IsFalse();
        await Assert.That(krl.IsRevoked(otherIssuer)).IsFalse();
    }


    [Test]
    public async Task Create_CarriesTheHeaderFieldsThatWereSet()
    {
        var generated = new DateTimeOffset(2026, 12, 10, 1, 2, 3, TimeSpan.Zero);

        var krl = new SshKrlBuilder()
            .SetVersion(42)
            .SetGeneratedDate(generated.AddMilliseconds(999))
            .SetComment("weekly")
            .Create();

        await Assert.That(krl.Version).IsEqualTo(42UL);
        await Assert.That(krl.GeneratedDate).IsEqualTo(generated);
        await Assert.That(krl.Comment).IsEqualTo("weekly");
    }


    [Test]
    public async Task Create_WithoutAGeneratedDate_UsesTheTimeOfCreation()
    {
        var before = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());

        var krl = new SshKrlBuilder().Create();

        await Assert.That(krl.GeneratedDate).IsGreaterThanOrEqualTo(before);
        await Assert.That(krl.GeneratedDate).IsLessThanOrEqualTo(DateTimeOffset.UtcNow);
    }


    [Test]
    public async Task Create_RevokingSerialsUpToTheLargest_RevokesTheLargest()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var krl = new SshKrlBuilder()
            .AddRevokedSerials(ca.PublicKey, UInt64.MaxValue - 1, UInt64.MaxValue)
            .Create();

        using var largest = IssueCertificate(ca, UInt64.MaxValue);
        using var below = IssueCertificate(ca, UInt64.MaxValue - 2);

        await Assert.That(krl.IsRevoked(largest)).IsTrue();
        await Assert.That(krl.IsRevoked(below)).IsFalse();
    }


    [Test]
    public async Task AddRevokedSerial_Zero_IsRefused()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var builder = new SshKrlBuilder();

        await Assert.That(() => builder.AddRevokedSerial(ca.PublicKey, 0)).Throws<ArgumentOutOfRangeException>();
        await Assert.That(() => builder.AddRevokedSerials(null, 0, 10)).Throws<ArgumentOutOfRangeException>();
    }


    [Test]
    public async Task AddRevokedSerials_EndingBeforeTheyStart_AreRefused()
    {
        await Assert.That(() => new SshKrlBuilder().AddRevokedSerials(null, 10, 9)).Throws<ArgumentOutOfRangeException>();
    }


    [Test]
    public async Task TextWithANulCharacter_IsRefused()
    {
        var builder = new SshKrlBuilder();

        await Assert.That(() => builder.SetComment("a\0b")).Throws<ArgumentException>();
        await Assert.That(() => builder.AddRevokedKeyId(null, "a\0b")).Throws<ArgumentException>();
    }


    [Test]
    [Arguments("SHA256:abc")]
    [Arguments("MD5:00:11")]
    [Arguments("SHA1:!!!!")]
    [Arguments("")]
    public async Task AddRevokedFingerprint_NotAnOpenSshFingerprint_IsRefused(string fingerprint)
    {
        await Assert.That(() => new SshKrlBuilder().AddRevokedFingerprint(fingerprint)).Throws<ArgumentException>();
    }


    [Test]
    public async Task AddRevokedFingerprint_WithAnUnsupportedHash_IsRefused()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);

        await Assert.That(() => new SshKrlBuilder().AddRevokedFingerprint(key.PublicKey, HashAlgorithmName.SHA512)).Throws<ArgumentException>();
    }


    [Test]
    public async Task AddRevokedFingerprint_FromAPaddedSha1String_RevokesTheKey()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var other = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var fingerprint = "SHA1:" + Convert.ToBase64String(SHA1.HashData(key.PublicKey.Blob.Span));

        var krl = new SshKrlBuilder().AddRevokedFingerprint(fingerprint).Create();

        await Assert.That(krl.IsRevoked(key.PublicKey)).IsTrue();
        await Assert.That(krl.IsRevoked(other.PublicKey)).IsFalse();
    }


    [Test]
    public async Task Create_ALongRunOfSerials_StaysSmall()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var empty = GetCaSectionSize(new SshKrlBuilder(), ca);

        var size = GetCaSectionSize(new SshKrlBuilder().AddRevokedSerials(ca.PublicKey, 1, 1_000_000), ca);

        //One range record: subtype, length and two serials
        await Assert.That(size - empty).IsLessThanOrEqualTo(21);
    }


    [Test]
    public async Task Create_DenseScatteredSerials_StaySmallerThanAList()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        var builder = Enumerable.Range(0, 1000).Aggregate(new SshKrlBuilder(), (b, i) => b.AddRevokedSerial(ca.PublicKey, 1 + 2 * (ulong)i));
        var empty = GetCaSectionSize(new SshKrlBuilder(), ca);

        var size = GetCaSectionSize(builder, ca);

        //A list would take 8000 bytes; 2000 serials' worth of bits take 250
        await Assert.That(size - empty).IsLessThan(300);
    }


    [Test]
    public async Task Create_RevokingTheSameThingsTwice_WritesThemOnce()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        SshKrlBuilder Revoke(SshKrlBuilder builder)
            => builder
                .AddRevokedSerials(ca.PublicKey, 10, 20)
                .AddRevokedKeyId(ca.PublicKey, "alice")
                .AddRevokedKey(key.PublicKey)
                .AddRevokedFingerprint(key.PublicKey, HashAlgorithmName.SHA256)
                .AddRevokedFingerprint(key.PublicKey, HashAlgorithmName.SHA1);
        var once = Revoke(new SshKrlBuilder().SetGeneratedDate(DateTimeOffset.UnixEpoch));

        var twice = Revoke(once).AddRevokedSerial(ca.PublicKey, 15);

        await Assert.That(twice.Create().RawData.ToArray()).IsEquivalentTo(once.Create().RawData.ToArray());
    }


    [Test]
    public async Task Builder_IsImmutable()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var certificate = IssueCertificate(ca, 5);
        var original = new SshKrlBuilder();

        original.AddRevokedSerial(ca.PublicKey, 5);

        await Assert.That(original.Create().IsRevoked(certificate)).IsFalse();
    }


    /// <summary>Measures a KRL with a revoked key ID under <paramref name="ca"/>, so the CA section is always present.</summary>
    private static int GetCaSectionSize(SshKrlBuilder builder, SshKey ca)
        => builder.SetGeneratedDate(DateTimeOffset.UnixEpoch).AddRevokedKeyId(ca.PublicKey, "x").Create().RawData.Length;


    internal static SshCertificate IssueCertificate(SshKey ca, ulong serial, string keyId = "", SshPublicKey? subject = null)
    {
        var builder = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetSerial(serial)
            .SetKeyId(keyId);
        return (subject != null ? builder.SetPublicKey(subject) : builder).Create();
    }
}
