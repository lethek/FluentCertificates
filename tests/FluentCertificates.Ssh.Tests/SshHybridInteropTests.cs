namespace FluentCertificates;

/// <summary>
/// Checks <c>ssh-mldsa44-ed25519</c> keys and certificates against OpenSSH 10.6p2, the first release with
/// that name, running in an <see cref="SshdContainer.AlpineEdge"/> container. The <c>ssh-keygen</c> on
/// <c>PATH</c> is not used, since it is usually older.
/// </summary>
#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here
[SkipUnlessDockerAvailable]
public class SshHybridInteropTests
{
    private const string IdentityPath = "/root/id";
    private const string Passphrase = "interop passphrase";


    [Test]
    [Arguments("mldsa44-ed25519", "ed25519", "ssh-mldsa44-ed25519-cert", "MLDSA44-ED25519-CERT", "ED25519", "ssh-ed25519")]
    [Arguments("mldsa44-ed25519", "mldsa44-ed25519", "ssh-mldsa44-ed25519-cert", "MLDSA44-ED25519-CERT", "MLDSA44-ED25519", "ssh-mldsa44-ed25519")]
    [Arguments("ecdsa", "mldsa44-ed25519", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ECDSA-CERT", "MLDSA44-ED25519", "ssh-mldsa44-ed25519")]
    public async Task SshKeygen_ListsACertificateFromTheBuilder(string subjectType, string caType, string certificateType, string subjectLabel, string caLabel, string signatureAlgorithm)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);
        using var ca = SshKey.Create(GetAlgorithm(caType));
        var subject = await container.GenerateKeyAsync("/root/subject", subjectType);

        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetPublicKey(subject)
            .SetKeyId("hybrid interop")
            .AddPrincipal("alice")
            .Create();
        await container.WriteFileAsync("/root/subject-cert.pub", certificate + "\n");

        //ssh-keygen -L checks the CA's signature as it loads the certificate, and refuses one that fails
        var (exitCode, listing, error) = await container.ExecAsync("ssh-keygen -L -f /root/subject-cert.pub");

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(listing).Contains($"Type: {certificateType} user certificate");
        await Assert.That(listing).Contains($"Public key: {subjectLabel} {subject.GetFingerprint()}");
        await Assert.That(listing).Contains($"Signing CA: {caLabel} {ca.PublicKey.GetFingerprint()} (using {signatureAlgorithm})");
        await Assert.That(listing).Contains("Key ID: \"hybrid interop\"");
    }


    [Test]
    public async Task SshKeygen_RefusesABuilderCertificateWhoseHybridSignatureIsAltered()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);
        using var ca = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
        using var certificate = new SshCertificateBuilder().SetCertificateAuthority(ca).Create();

        //The last byte belongs to the Ed25519 half; the ML-DSA half alone still verifies
        var rawData = certificate.RawData.ToArray();
        rawData[^1] ^= 0x01;
        await container.WriteFileAsync("/root/subject-cert.pub", SshCertificate.Load(rawData) + "\n");

        var (exitCode, _, error) = await container.ExecAsync("ssh-keygen -L -f /root/subject-cert.pub");

        await Assert.That(exitCode).IsNotEqualTo(0);
        await Assert.That(error).Contains("incorrect signature");
    }


    [Test]
    public async Task Parse_AKeyAndCertificateFromSshKeygen_VerifiesAgainstItsCa()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);
        var ca = await container.GenerateKeyAsync("/root/ca", "mldsa44-ed25519");
        var subject = await container.GenerateKeyAsync("/root/subject", "mldsa44-ed25519");

        var (exitCode, output, error) = await container.ExecAsync("""
            set -e
            ssh-keygen -q -s /root/ca -I from-ssh-keygen -n alice -z 7 /root/subject.pub
            ssh-keygen -l -f /root/subject.pub
            cat /root/subject-cert.pub
            """);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        using var certificate = SshCertificate.Parse(lines[1]);

        await Assert.That(lines[0]).Contains($" {subject.GetFingerprint()} ");
        await Assert.That(certificate.KeyType).IsEqualTo("ssh-mldsa44-ed25519-cert");
        await Assert.That(certificate.PublicKey.Blob.ToArray()).IsEquivalentTo(subject.Blob.ToArray());
        await Assert.That(certificate.KeyId).IsEqualTo("from-ssh-keygen");
        await Assert.That(certificate.Serial).IsEqualTo(7UL);
        await Assert.That(certificate.VerifySignature(ca)).IsTrue();
    }


    [Test]
    public async Task Sshd_AcceptsALoginWithAUserCertificateFromAHybridCa()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var userCa = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(userCa)
            .SetKeyAlgorithm(SshKeyAlgorithm.ECDsaP384)
            .AddPrincipal(SshdContainer.User)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);

        await container.WriteFileAsync(IdentityPath, certificate.Key!.ExportPkcs8PrivateKeyPem(), isPrivate: true);
        await container.WriteFileAsync(IdentityPath + "-cert.pub", certificate + "\n");
        await container.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await container.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SshKeygen_DerivesThePublicKeyFromAHybridOpenSshExport(bool encrypted)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var key = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);
        await container.WriteFileAsync(IdentityPath, encrypted ? key.ExportEncryptedOpenSshPrivateKeyPem(Passphrase) : key.ExportOpenSshPrivateKeyPem(), isPrivate: true);

        var (exitCode, output, error) = await container.ExecAsync($"ssh-keygen -y -P '{(encrypted ? Passphrase : "")}' -f {IdentityPath}");

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.TrimEnd('\r', '\n')).IsEqualTo(key.PublicKey.ToString());
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportFromPem_ReadsAHybridKeyFromSshKeygen(bool encrypted)
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);
        var (exitCode, output, error) = await container.ExecAsync($"""
            set -e
            ssh-keygen -q -t mldsa44-ed25519 -N '{(encrypted ? Passphrase : "")}' -C '' -f /root/generated
            cat /root/generated.pub
            cat /root/generated
            """);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        var publicLine = output[..output.IndexOf('\n')];

        using var key = encrypted ? SshKey.ImportFromEncryptedPem(output, Passphrase) : SshKey.ImportFromPem(output);

        await Assert.That(key.PublicKey.ToString()).IsEqualTo(SshPublicKey.Parse(publicLine.Trim()).ToString());
        await Assert.That(SshPublicKey.Parse(publicLine.Trim()).Verify("data"u8, key.Sign("data"u8))).IsTrue();
    }


    [Test]
    public async Task Sshd_AcceptsALoginWithAHybridUserKeySavedAsOpenSshPrivateKey()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa44);
        using var userCa = SshKey.Create(SshKeyAlgorithm.MLDsa44WithEd25519);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(userCa)
            .SetKeyAlgorithm(SshKeyAlgorithm.MLDsa44WithEd25519)
            .AddPrincipal(SshdContainer.User)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();
        await using var container = await SshdContainer.StartAsync(SshdContainer.AlpineEdge);

        await container.WriteFileAsync(IdentityPath, certificate.Key!.ExportOpenSshPrivateKeyPem(), isPrivate: true);
        await container.WriteFileAsync(IdentityPath + "-cert.pub", certificate + "\n");
        await container.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await container.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    private static SshKeyAlgorithm GetAlgorithm(string sshKeygenType)
        => sshKeygenType switch {
            "ed25519" => SshKeyAlgorithm.Ed25519,
            "mldsa44-ed25519" => SshKeyAlgorithm.MLDsa44WithEd25519,
            _ => throw new ArgumentOutOfRangeException(nameof(sshKeygenType), sshKeygenType, null)
        };
}
