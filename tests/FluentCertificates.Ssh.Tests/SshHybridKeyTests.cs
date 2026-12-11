using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>
/// The ML-DSA-44 + Ed25519 hybrid of draft-ietf-sshm-composite-sigs-01, <c>ssh-mldsa44-ed25519</c>. The
/// <c>pq_*</c> fixtures came from OpenSSH 10.6p2's <c>ssh-keygen</c>, except <c>pq_draft_mldsa44_ed25519.pub</c>,
/// which is the draft's appendix example key.
/// </summary>
#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here
public class SshHybridKeyTests
{
    private const string KeyType = "ssh-mldsa44-ed25519";
    private const string CertificateType = "ssh-mldsa44-ed25519-cert";


    [Test]
    public async Task Parse_TheDraftExampleKey_HasTheFingerprintOfTheDraftsSshfpRecord()
    {
        var line = TestData.ReadLine("pq_draft_mldsa44_ed25519.pub");

        var key = SshPublicKey.Parse(line);

        //draft-ietf-sshm-composite-sigs-01 s6 gives the SHA-256 SSHFP record for its example key in hex
        var sshfp = Convert.FromHexString("2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928");
        await Assert.That(key.KeyType).IsEqualTo(KeyType);
        await Assert.That(key.Blob.Length).IsEqualTo(1371);
        await Assert.That(key.GetFingerprint()).IsEqualTo("SHA256:" + Convert.ToBase64String(sshfp).TrimEnd('='));
        await Assert.That(key.ToString()).IsEqualTo(line);
    }


    [Test]
    public async Task Parse_AnSshKeygenKey_HasTheFingerprintSshKeygenPrinted()
    {
        var key = SshPublicKey.Parse(TestData.ReadLine("pq_subject_mldsa44.pub"));

        await Assert.That(key.GetFingerprint()).IsEqualTo("SHA256:XTF6CK6VB7mSVVXB/5C3th5oMfriKXqytcoYiKMxrRM");
        await Assert.That(key.Comment).IsEqualTo("user-mldsa44");
    }


    [Test]
    public async Task Parse_AnSshKeygenCertificateForAHybridKey_ReadsItsFieldsAndVerifiesAgainstItsEd25519Ca()
    {
        var line = TestData.ReadLine("pq_user_mldsa44_by_ed25519-cert.pub");
        var subject = SshPublicKey.Parse(TestData.ReadLine("pq_subject_mldsa44.pub"));
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_ed25519.pub"));

        using var certificate = SshCertificate.Parse(line);

        await Assert.That(certificate.KeyType).IsEqualTo(CertificateType);
        await Assert.That(certificate.PublicKey.Blob.ToArray()).IsEquivalentTo(subject.Blob.ToArray());
        await Assert.That(certificate.Serial).IsEqualTo(103UL);
        await Assert.That(certificate.KeyId).IsEqualTo("user_mldsa44-by-ca_ed25519");
        await Assert.That(certificate.Principals).IsEquivalentTo(["alice", "bob"]);
        await Assert.That(certificate.SignatureAlgorithm).IsEqualTo("ssh-ed25519");
        await Assert.That(certificate.VerifySignature(ca)).IsTrue();
        await Assert.That(certificate.ToString()).IsEqualTo(line);
    }


    [Test]
    [Arguments("pq_user_mldsa44_by_mldsa44-cert.pub", CertificateType)]
    [Arguments("pq_user_p384_by_mldsa44-cert.pub", "ecdsa-sha2-nistp384-cert-v01@openssh.com")]
    public async Task Parse_AnSshKeygenCertificateFromAHybridCa_NamesTheCaAndItsSignatureAlgorithm(string fixture, string certificateType)
    {
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_mldsa44.pub"));

        using var certificate = SshCertificate.Parse(TestData.ReadLine(fixture));

        await Assert.That(certificate.KeyType).IsEqualTo(certificateType);
        await Assert.That(certificate.CertificateAuthority.Blob.ToArray()).IsEquivalentTo(ca.Blob.ToArray());
        await Assert.That(certificate.SignatureAlgorithm).IsEqualTo(KeyType);
    }


    [Test]
    //OpenSSH 10.4p1 and 10.5p1 used the first two names, which 10.6p1 dropped; the third mixes the two suffixes
    [Arguments("ssh-mldsa44-ed25519-cert-v01@openssh.com")]
    [Arguments("ssh-mldsa44-ed25519@openssh.com")]
    [Arguments("ssh-ed25519-cert")]
    public async Task Load_AVendorOrMismatchedCertificateType_ThrowsNotSupported(string keyType)
    {
        var writer = new SshWriter();
        writer.WriteString(keyType);

        await Assert.That(() => SshCertificate.Load(writer.GetBytes())).Throws<NotSupportedException>();
    }


    [Test]
    public async Task Parse_AHybridCertificateTypeAsAPublicKey_ThrowsNotSupported()
        => await Assert.That(() => SshPublicKey.Parse(CertificateType + " AAAA")).Throws<NotSupportedException>().WithMessageContaining("certificate");


    [Test]
    [Arguments("pq_user_mldsa44_by_mldsa44-cert.pub")]
    [Arguments("pq_user_p384_by_mldsa44-cert.pub")]
    public async Task VerifySignature_AnSshKeygenCertificateFromAHybridCa_IsValidForThatCaAlone(string fixture)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_mldsa44.pub"));
        var otherCa = SshPublicKey.Parse(TestData.ReadLine("pq_subject_mldsa44.pub"));

        using var certificate = SshCertificate.Parse(TestData.ReadLine(fixture));

        await Assert.That(certificate.VerifySignature(ca)).IsTrue();
        await Assert.That(certificate.VerifySignature(otherCa)).IsFalse();
    }


    /// <summary>
    /// The signature ends with the 2420-byte ML-DSA-44 signature and then the 64-byte Ed25519 one, so these
    /// offsets from the end alter the Ed25519 part, the end of the ML-DSA part, and the start of the ML-DSA part.
    /// </summary>
    [Test]
    [Arguments(1)]
    [Arguments(65)]
    [Arguments(2484)]
    public async Task VerifySignature_WithOneComponentAltered_IsFalse(int offsetFromEnd)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_mldsa44.pub"));
        var rawData = SshCertificate.Parse(TestData.ReadLine("pq_user_mldsa44_by_mldsa44-cert.pub")).RawData.ToArray();

        rawData[^offsetFromEnd] ^= 0x01;
        using var certificate = SshCertificate.Load(rawData);

        await Assert.That(certificate.VerifySignature(ca)).IsFalse();
    }


    [Test]
    public async Task VerifySignature_WhereMLDsa44IsUnavailable_ThrowsPlatformNotSupported()
    {
        SkipIfMLDsa44IsSupported();
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_mldsa44.pub"));
        using var certificate = SshCertificate.Parse(TestData.ReadLine("pq_user_mldsa44_by_mldsa44-cert.pub"));

        await Assert.That(() => certificate.VerifySignature(ca)).Throws<PlatformNotSupportedException>();
    }


    [Test]
    public async Task Create_MakesAKeyWhoseSignaturesItsPublicKeyVerifies()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var key = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
        var data = "data to sign"u8.ToArray();

        var signature = key.Sign(data);

        var (format, length) = ReadSignatureFormatAndLength(signature);
        await Assert.That(SshKeyAlgorithm.MLDsa44WithEd25519.KeyType).IsEqualTo(KeyType);
        await Assert.That(key.PublicKey.KeyType).IsEqualTo(KeyType);
        await Assert.That(key.PublicKey.Blob.Length).IsEqualTo(1371);
        await Assert.That(SshPublicKey.Parse(key.PublicKey.ToString()).Blob.ToArray()).IsEquivalentTo(key.PublicKey.Blob.ToArray());
        await Assert.That(format).IsEqualTo(KeyType);
        await Assert.That(length).IsEqualTo(2484);
        await Assert.That(key.Verify(data, signature)).IsTrue();
        await Assert.That(key.Verify("other data"u8, signature)).IsFalse();
    }


    [Test]
    public async Task Create_WhereMLDsa44IsUnavailable_ThrowsPlatformNotSupported()
    {
        SkipIfMLDsa44IsSupported();

        await Assert.That(() => SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519)).Throws<PlatformNotSupportedException>();
    }


    /// <summary>OpenSSH reads and writes a hybrid private key only as openssh-key-v1, never as PKCS#8.</summary>
    [Test]
    public async Task ExportPkcs8_ThrowsNotSupported()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var key = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);

        await Assert.That(() => key.ExportPkcs8PrivateKeyPem()).Throws<NotSupportedException>();
        await Assert.That(() => key.ExportEncryptedPkcs8PrivateKeyPem("password", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000))).Throws<NotSupportedException>();
    }


    public static IEnumerable<Func<(SshKeyAlgorithm Subject, string CertificateType, SshKeyAlgorithm Ca)>> SubjectAndCaAlgorithms()
    {
        yield return () => (SshKeyAlgorithm.MLDsa44WithEd25519, CertificateType, SshKeyAlgorithm.Ed25519);
        yield return () => (SshKeyAlgorithm.ECDsaP384, "ecdsa-sha2-nistp384-cert-v01@openssh.com", SshKeyAlgorithm.MLDsa44WithEd25519);
        yield return () => (SshKeyAlgorithm.MLDsa44WithEd25519, CertificateType, SshKeyAlgorithm.MLDsa44WithEd25519);
    }


    [Test]
    [MethodDataSource(nameof(SubjectAndCaAlgorithms))]
    public async Task SshCertificateBuilder_IssuesACertificateThatParsesBackAndVerifies(SshKeyAlgorithm subject, string certificateType, SshKeyAlgorithm caAlgorithm)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var ca = SshKey.Create(caAlgorithm);

        using var issued = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetKeyAlgorithm(subject)
            .SetSerial(42)
            .AddPrincipal("alice")
            .Create();
        using var parsed = SshCertificate.Parse(issued.ToString());

        await Assert.That(parsed.KeyType).IsEqualTo(certificateType);
        await Assert.That(parsed.PublicKey.Blob.ToArray()).IsEquivalentTo(issued.Key!.PublicKey.Blob.ToArray());
        await Assert.That(parsed.Serial).IsEqualTo(42UL);
        await Assert.That(parsed.SignatureAlgorithm).IsEqualTo(ca.PublicKey.KeyType);
        await Assert.That(parsed.VerifySignature(ca.PublicKey)).IsTrue();
    }


    [Test]
    public async Task SshKrl_RevokesACertificateFromAHybridCaBySerial()
    {
        var ca = SshPublicKey.Parse(TestData.ReadLine("pq_ca_mldsa44.pub"));
        using var revoked = SshCertificate.Parse(TestData.ReadLine("pq_user_mldsa44_by_mldsa44-cert.pub"));
        using var kept = SshCertificate.Parse(TestData.ReadLine("pq_user_p384_by_mldsa44-cert.pub"));

        var krl = SshKrl.Load(new SshKrlBuilder().AddRevokedSerial(ca, 101).Create().RawData.Span);

        await Assert.That(krl.IsRevoked(revoked)).IsTrue();
        await Assert.That(krl.IsRevoked(kept)).IsFalse();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SshKrl_RevokesAHybridKeyAndItsCertificates(bool byFingerprint)
    {
        var key = SshPublicKey.Parse(TestData.ReadLine("pq_subject_mldsa44.pub"));
        var otherKey = SshPublicKey.Parse(TestData.ReadLine("pq_subject_p384.pub"));
        using var certificate = SshCertificate.Parse(TestData.ReadLine("pq_user_mldsa44_by_ed25519-cert.pub"));

        var builder = byFingerprint
            ? new SshKrlBuilder().AddRevokedFingerprint(key, HashAlgorithmName.SHA256)
            : new SshKrlBuilder().AddRevokedKey(key);
        var krl = SshKrl.Load(builder.Create().RawData.Span);

        await Assert.That(krl.IsRevoked(key)).IsTrue();
        await Assert.That(krl.IsRevoked(certificate)).IsTrue();
        await Assert.That(krl.IsRevoked(otherKey)).IsFalse();
    }


    private static (string Format, int Length) ReadSignatureFormatAndLength(byte[] signature)
    {
        var reader = new SshReader(signature);
        return (reader.ReadUtf8String(), reader.ReadString().Length);
    }


    /// <summary>Skips a test that covers the platforms without ML-DSA-44, such as .NET 8 and 9.</summary>
    private static void SkipIfMLDsa44IsSupported()
    {
        if (KeyAlgorithm.MLDsa44.IsSupported) {
            Skip.Test("ML-DSA-44 is available on this runtime and platform");
        }
    }
}
