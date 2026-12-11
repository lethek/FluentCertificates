using System.Security.Cryptography;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

public class SshCertificateBuilderTests
{
    private static readonly SshKey Ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
    private static readonly SshKey Subject = SshKey.Create(SshKeyAlgorithm.Ed25519);


    private static SshCertificateBuilder CreateBuilder()
        => new SshCertificateBuilder()
            .SetCertificateAuthority(Ca)
            .SetPublicKey(Subject.PublicKey);


    private static CertificateFields CreateAndDecode(SshCertificateBuilder builder)
    {
        using var certificate = builder.Create();
        return CertificateFields.Decode(certificate);
    }


    [Test]
    public async Task Create_CarriesTheSubjectKeyAndIsSignedByTheCa()
    {
        using var certificate = CreateBuilder().Create();
        var fields = CertificateFields.Decode(certificate);

        await Assert.That(certificate.KeyType).IsEqualTo("ssh-ed25519-cert-v01@openssh.com");
        await Assert.That(fields.KeyType).IsEqualTo(certificate.KeyType);
        await Assert.That(fields.PublicKeyBlob).IsEquivalentTo(Subject.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(fields.SignatureKey).IsEquivalentTo(Ca.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(Ca.PublicKey.Verify(fields.SignedData, fields.Signature)).IsTrue();
        await Assert.That(fields.Nonce.Length).IsEqualTo(32);
        await Assert.That(fields.Reserved).IsEmpty();
        await Assert.That(certificate.Key).IsNull();
    }


    [Test]
    public async Task ToString_FormatsTheCertPubLine()
    {
        using var certificate = CreateBuilder().Create();

        await Assert.That(certificate.ToString()).IsEqualTo($"{certificate.KeyType} {Convert.ToBase64String(certificate.RawData.Span)}");
    }


    [Test]
    public async Task Create_UsesAFreshNonceEachTime()
    {
        var builder = CreateBuilder();

        await Assert.That(CreateAndDecode(builder).Nonce).IsNotEquivalentTo(CreateAndDecode(builder).Nonce, CollectionOrdering.Matching);
    }


    [Test]
    public async Task Create_DefaultsToAUserCertificate()
        => await Assert.That(CreateAndDecode(CreateBuilder()).Type).IsEqualTo(1u);


    [Test]
    public async Task SetCertificateType_Host_IssuesAHostCertificate()
        => await Assert.That(CreateAndDecode(CreateBuilder().SetCertificateType(SshCertificateType.Host)).Type).IsEqualTo(2u);


    [Test]
    public async Task SetKeyId_CarriesTheKeyId()
        => await Assert.That(CreateAndDecode(CreateBuilder().SetKeyId("alice@laptop")).KeyId).IsEqualTo("alice@laptop");


    [Test]
    public async Task Create_DefaultsToAnEmptyKeyId()
        => await Assert.That(CreateAndDecode(CreateBuilder()).KeyId).IsEqualTo("");


    [Test]
    public async Task SetSerial_CarriesTheSerial()
        => await Assert.That(CreateAndDecode(CreateBuilder().SetSerial(UInt64.MaxValue - 1)).Serial).IsEqualTo(UInt64.MaxValue - 1);


    [Test]
    public async Task Create_DrawsARandomSerialForEachCertificateWhenNoneIsSet()
    {
        var builder = CreateBuilder();
        var serials = Enumerable.Range(0, 4).Select(_ => CreateAndDecode(builder).Serial).ToList();

        await Assert.That(serials.Distinct().Count()).IsEqualTo(4);
    }


    [Test]
    public async Task AddPrincipals_CarriesThePrincipalsInOrder()
    {
        var fields = CreateAndDecode(CreateBuilder().AddPrincipal("root").AddPrincipals("bob", "alice"));

        await Assert.That(fields.Principals).IsEquivalentTo(["root", "bob", "alice"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task Create_DefaultsToNoPrincipals()
        => await Assert.That(CreateAndDecode(CreateBuilder()).Principals).IsEmpty();


    [Test]
    public async Task SetNotBeforeAndSetNotAfter_CarryTheValidityInUnixSeconds()
    {
        var fields = CreateAndDecode(CreateBuilder()
            .SetNotBefore(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero))
            .SetNotAfter(new DateTimeOffset(2027, 1, 1, 10, 0, 0, TimeSpan.FromHours(10))));

        await Assert.That(fields.ValidAfter).IsEqualTo(1767225600ul);
        await Assert.That(fields.ValidBefore).IsEqualTo(1798761600ul);
    }


    [Test]
    public async Task SetValidity_StartsAtTheGivenTimeAndLastsTheGivenDuration()
    {
        var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var fields = CreateAndDecode(CreateBuilder().SetValidity(from, TimeSpan.FromDays(1)));

        await Assert.That(fields.ValidAfter).IsEqualTo(1767225600ul);
        await Assert.That(fields.ValidBefore).IsEqualTo(1767225600ul + 86400);
    }


    [Test]
    public async Task SetValidity_WithADurationAlone_StartsNow()
    {
        var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var fields = CreateAndDecode(CreateBuilder().SetValidity(TimeSpan.FromHours(8)));
        var after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        await Assert.That((long)fields.ValidAfter).IsBetween(before, after);
        await Assert.That(fields.ValidBefore - fields.ValidAfter).IsEqualTo(8ul * 3600);
    }


    [Test]
    public async Task SetValidity_RefusesADurationThatIsNotPositive()
        => await Assert.That(() => CreateBuilder().SetValidity(DateTimeOffset.UtcNow, TimeSpan.Zero)).Throws<ArgumentOutOfRangeException>();


    [Test]
    public async Task SetValidForever_EncodesTheWholeRange()
    {
        var fields = CreateAndDecode(CreateBuilder().SetValidForever());

        await Assert.That(fields.ValidAfter).IsEqualTo(0ul);
        await Assert.That(fields.ValidBefore).IsEqualTo(UInt64.MaxValue);
    }


    [Test]
    public async Task SetNotAfter_AfterSetValidForever_KeepsTheOpenStart()
    {
        var fields = CreateAndDecode(CreateBuilder().SetValidForever().SetNotAfter(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero)));

        await Assert.That(fields.ValidAfter).IsEqualTo(0ul);
        await Assert.That(fields.ValidBefore).IsEqualTo(1798761600ul);
    }


    [Test]
    public async Task Create_DefaultsToAValidityOfAnHourEitherSideOfNow()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var fields = CreateAndDecode(CreateBuilder());

        await Assert.That((long)fields.ValidAfter).IsBetween(now - 3600 - 5, now - 3600 + 5);
        await Assert.That((long)fields.ValidBefore).IsBetween(now + 3600 - 5, now + 3600 + 5);
    }


    [Test]
    public async Task Create_RefusesAValidityThatEndsBeforeItStarts()
    {
        var builder = CreateBuilder()
            .SetNotBefore(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero))
            .SetNotAfter(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

        await Assert.That(builder.Create).Throws<InvalidOperationException>();
    }


    [Test]
    public async Task SetNotBefore_RefusesATimeBeforeTheUnixEpoch()
        => await Assert.That(() => CreateBuilder().SetNotBefore(new DateTimeOffset(1969, 12, 31, 0, 0, 0, TimeSpan.Zero))).Throws<ArgumentOutOfRangeException>();


    [Test]
    public async Task Create_DefaultsToNoCriticalOptionsAndNoExtensions()
    {
        var fields = CreateAndDecode(CreateBuilder());

        await Assert.That(fields.CriticalOptions).IsEmpty();
        await Assert.That(fields.Extensions).IsEmpty();
    }


    [Test]
    public async Task StandardCriticalOptions_AreEncodedAsPROTOCOLCertkeysSpecifies()
    {
        var fields = CreateAndDecode(CreateBuilder()
            .SetVerifyRequired()
            .SetSourceAddresses("10.0.0.0/8", "::1")
            .SetForceCommand("/usr/bin/backup --run"));

        await Assert.That(fields.CriticalOptions.Select(option => option.Name)).IsEquivalentTo(["force-command", "source-address", "verify-required"], CollectionOrdering.Matching);
        await Assert.That(CertificateFields.ReadValue(fields.CriticalOptions[0].Data)).IsEqualTo("/usr/bin/backup --run");
        await Assert.That(CertificateFields.ReadValue(fields.CriticalOptions[1].Data)).IsEqualTo("10.0.0.0/8,::1");
        await Assert.That(fields.CriticalOptions[2].Data).IsEmpty();
    }


    [Test]
    public async Task SetForceCommand_ReplacesAnEarlierForceCommand()
    {
        var fields = CreateAndDecode(CreateBuilder().SetForceCommand("/bin/false").SetForceCommand("/bin/true"));

        await Assert.That(fields.CriticalOptions.Length).IsEqualTo(1);
        await Assert.That(CertificateFields.ReadValue(fields.CriticalOptions[0].Data)).IsEqualTo("/bin/true");
    }


    [Test]
    public async Task SetVerifyRequired_False_RemovesIt()
        => await Assert.That(CreateAndDecode(CreateBuilder().SetVerifyRequired().SetVerifyRequired(false)).CriticalOptions).IsEmpty();


    [Test]
    public async Task SetSourceAddresses_RefusesAnEmptyList()
        => await Assert.That(() => CreateBuilder().SetSourceAddresses()).Throws<ArgumentException>();


    [Test]
    public async Task Extensions_AreSortedByNameWhateverOrderTheyWereAdded()
    {
        var fields = CreateAndDecode(CreateBuilder()
            .AddExtensions(SshCertificateExtensions.PermitUserRc, SshCertificateExtensions.PermitPty, SshCertificateExtensions.PermitX11Forwarding)
            .AddExtension(SshCertificateExtensions.NoTouchRequired)
            .AddExtension("login@example.com", "alice")
            .AddExtensions(SshCertificateExtensions.PermitAgentForwarding, SshCertificateExtensions.PermitPortForwarding));

        //Ordinal order puts the upper-case X of permit-X11-forwarding before every lower-case letter
        await Assert.That(fields.Extensions.Select(extension => extension.Name)).IsEquivalentTo([
            "login@example.com", "no-touch-required", "permit-X11-forwarding", "permit-agent-forwarding",
            "permit-port-forwarding", "permit-pty", "permit-user-rc"
        ], CollectionOrdering.Matching);
        await Assert.That(CertificateFields.ReadValue(fields.Extensions[0].Data)).IsEqualTo("alice");
        await Assert.That(fields.Extensions.Skip(1).All(extension => extension.Data.Length == 0)).IsTrue();
    }


    [Test]
    public async Task Extensions_AreSortedByTheirUtf8Bytes()
    {
        //UTF-16 ordinal order puts the surrogate pair of U+1F600 before U+E000; UTF-8 byte order, which ssh-keygen's strcmp uses, does not
        var fields = CreateAndDecode(CreateBuilder().AddExtensions("\U0001F600@example.com", "@example.com"));

        await Assert.That(fields.Extensions.Select(extension => extension.Name)).IsEquivalentTo(["@example.com", "\U0001F600@example.com"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddCriticalOption_CarriesArbitraryOptionsSortedAmongTheStandardOnes()
    {
        var fields = CreateAndDecode(CreateBuilder()
            .AddCriticalOption("zz-flag@example.com")
            .SetForceCommand("/bin/true")
            .AddCriticalOption("aa@example.com", "value"));

        await Assert.That(fields.CriticalOptions.Select(option => option.Name)).IsEquivalentTo(["aa@example.com", "force-command", "zz-flag@example.com"], CollectionOrdering.Matching);
        await Assert.That(CertificateFields.ReadValue(fields.CriticalOptions[0].Data)).IsEqualTo("value");
        await Assert.That(fields.CriticalOptions[2].Data).IsEmpty();
    }


    [Test]
    public async Task AddExtension_SameNameAndValueTwice_IsWrittenOnce()
    {
        var fields = CreateAndDecode(CreateBuilder()
            .AddExtension(SshCertificateExtensions.PermitPty)
            .AddExtensions(SshCertificateExtensions.PermitPty, SshCertificateExtensions.PermitPty));

        await Assert.That(fields.Extensions.Length).IsEqualTo(1);
    }


    [Test]
    public async Task AddExtension_SameNameWithADifferentValue_Throws()
    {
        var builder = CreateBuilder().AddExtension("login@example.com", "alice");

        await Assert.That(() => builder.AddExtension("login@example.com", "bob")).Throws<ArgumentException>();
        await Assert.That(() => builder.AddExtension("login@example.com")).Throws<ArgumentException>();
    }


    [Test]
    public async Task AddCriticalOption_NamingAnOptionAlreadySetToADifferentValue_Throws()
    {
        var builder = CreateBuilder().SetForceCommand("/bin/true");

        await Assert.That(() => builder.AddCriticalOption(SshCriticalOptions.ForceCommand, "/bin/false")).Throws<ArgumentException>();
        await Assert.That(CertificateFields.ReadValue(CreateAndDecode(builder.AddCriticalOption(SshCriticalOptions.ForceCommand, "/bin/true")).CriticalOptions[0].Data)).IsEqualTo("/bin/true");
    }


    [Test]
    public async Task AddExtension_RefusesAnEmptyName()
        => await Assert.That(() => CreateBuilder().AddExtension("")).Throws<ArgumentException>();


    [Test]
    public async Task Builder_IsImmutable()
    {
        var original = CreateBuilder();
        original.AddPrincipal("alice").AddExtension(SshCertificateExtensions.PermitPty).SetForceCommand("/bin/true").SetKeyId("changed");

        var fields = CreateAndDecode(original);

        await Assert.That(fields.Principals).IsEmpty();
        await Assert.That(fields.Extensions).IsEmpty();
        await Assert.That(fields.CriticalOptions).IsEmpty();
        await Assert.That(fields.KeyId).IsEqualTo("");
    }


    [Test]
    public async Task Create_WithNoPublicKey_GeneratesAnEcdsaP384KeyAndReturnsIt()
    {
        using var certificate = new SshCertificateBuilder().SetCertificateAuthority(Ca).Create();
        var fields = CertificateFields.Decode(certificate);

        await Assert.That(certificate.Key).IsNotNull();
        await Assert.That(certificate.Key!.PublicKey.KeyType).IsEqualTo("ecdsa-sha2-nistp384");
        await Assert.That(fields.PublicKeyBlob).IsEquivalentTo(certificate.Key.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task Create_WithNoPublicKey_GeneratesAKeyOfTheAlgorithmSet()
    {
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(Ca)
            .SetKeyAlgorithm(SshKeyAlgorithm.ECDsaP256)
            .Create();

        await Assert.That(certificate.Key!.PublicKey.KeyType).IsEqualTo("ecdsa-sha2-nistp256");
        await Assert.That(CertificateFields.Decode(certificate).PublicKeyBlob).IsEquivalentTo(certificate.Key.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task Create_WithEd25519Set_GeneratesAnEd25519Key()
    {
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(Ca)
            .SetKeyAlgorithm(SshKeyAlgorithm.Ed25519)
            .Create();

        await Assert.That(certificate.Key!.PublicKey.KeyType).IsEqualTo("ssh-ed25519");
        await Assert.That(CertificateFields.Decode(certificate).PublicKeyBlob).IsEquivalentTo(certificate.Key.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task Dispose_DisposesTheGeneratedKey()
    {
        var certificate = new SshCertificateBuilder().SetCertificateAuthority(Ca).Create();
        var key = certificate.Key!;

        certificate.Dispose();

        await Assert.That(() => key.Sign("data"u8)).Throws<ObjectDisposedException>();
    }


    [Test]
    public async Task SetPublicKey_RefusesACertificateLine()
    {
        using var certificate = CreateBuilder().Create();

        await Assert.That(() => CreateBuilder().SetPublicKey(certificate.ToString())).Throws<NotSupportedException>();
    }


    [Test]
    public async Task SetPublicKey_AcceptsAPubLine()
    {
        var fields = CreateAndDecode(CreateBuilder().SetPublicKey(Subject.PublicKey + " alice@laptop"));

        await Assert.That(fields.PublicKeyBlob).IsEquivalentTo(Subject.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
    }


    [Test]
    public async Task Create_WithNoCertificateAuthority_Throws()
        => await Assert.That(() => new SshCertificateBuilder().SetPublicKey(Subject.PublicKey).Create()).Throws<InvalidOperationException>();


    [Test]
    public async Task Create_WithAnRsaCa_SignsWithRsaSha2_512ByDefault()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.RSA(2048));
        var fields = CreateAndDecode(CreateBuilder().SetCertificateAuthority(ca));

        await Assert.That(ReadSignatureFormat(fields.Signature)).IsEqualTo("rsa-sha2-512");
        await Assert.That(ca.PublicKey.Verify(fields.SignedData, fields.Signature)).IsTrue();
    }


    [Test]
    public async Task SetRsaHashAlgorithm_Sha256_SignsWithRsaSha2_256()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.RSA(2048));
        var fields = CreateAndDecode(CreateBuilder().SetCertificateAuthority(ca).SetRsaHashAlgorithm(HashAlgorithmName.SHA256));

        await Assert.That(ReadSignatureFormat(fields.Signature)).IsEqualTo("rsa-sha2-256");
        await Assert.That(ca.PublicKey.Verify(fields.SignedData, fields.Signature)).IsTrue();
    }


    [Test]
    public async Task SetRsaHashAlgorithm_RefusesSha1()
        => await Assert.That(() => CreateBuilder().SetRsaHashAlgorithm(HashAlgorithmName.SHA1)).Throws<ArgumentException>();


    [Test]
    public async Task Create_RefusesAnRsaHashAlgorithmWithANonRsaCa()
        => await Assert.That(() => CreateBuilder().SetRsaHashAlgorithm(HashAlgorithmName.SHA256).Create()).Throws<InvalidOperationException>();


    [Test]
    public async Task SetCertificateAuthority_AcceptsACertificateKeyAndLeavesItUndisposed()
    {
        using var caKey = new CertificateKey(ECDsa.Create(ECCurve.NamedCurves.nistP384));
        var fields = CreateAndDecode(CreateBuilder().SetCertificateAuthority(caKey));

        var ecdsa = (ECDsa)caKey.AsAsymmetricAlgorithm!;
        await Assert.That(ReadSignatureFormat(fields.Signature)).IsEqualTo("ecdsa-sha2-nistp384");
        await Assert.That(() => ecdsa.ExportParameters(false)).ThrowsNothing();
    }


    [Test]
    public async Task SetCertificateAuthority_AcceptsAnAsymmetricAlgorithmAndLeavesItUndisposed()
    {
        using var rsa = RSA.Create(2048);
        var fields = CreateAndDecode(CreateBuilder().SetCertificateAuthority(rsa));

        await Assert.That(ReadSignatureFormat(fields.Signature)).IsEqualTo("rsa-sha2-512");
        await Assert.That(() => rsa.SignData("data"u8.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).ThrowsNothing();
    }


    [Test]
    public async Task CertificateAuthority_ExposesTheCaPublicKey()
        => await Assert.That(CreateBuilder().CertificateAuthority!.Blob.ToArray()).IsEquivalentTo(Ca.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);


    private static string ReadSignatureFormat(byte[] signature)
    {
        var reader = new SshReader(signature);
        return reader.ReadUtf8String();
    }
}
